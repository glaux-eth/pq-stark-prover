"""Zero-dependency checks for relative Markdown links and documentation hygiene."""

from __future__ import annotations

import html
import re
import string
import subprocess
import tempfile
import unittest
from collections.abc import Iterator
from html.parser import HTMLParser
from pathlib import Path
from typing import Literal
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent
CANONICAL_SECURITY_EMAIL = "glaux-eth@protonmail.com"
README_AI_ATTRIBUTION_LINE = "AI tools assisted with implementation and review."
_README_ATTRIBUTION_FOOTER_RE = re.compile(
    r"(?:^|\n)Author: \S[^\n]* \(\[@bernalli\]\(https://github\.com/bernalli\)\)\n\n"
    + re.escape(README_AI_ATTRIBUTION_LINE)
    + r"\Z"
)

_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}[^`\n]*|~{3,}[^\n]*)$")
_FENCE_CLOSE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$")
_FENCE_RUN_RE = re.compile(r"`+|~+")
_QUOTE_RE = re.compile(r"^ {0,3}> ?")
_LIST_RE = re.compile(r"^ {0,3}(?:[-+*]|[0-9]{1,9}[.)]) {1,4}(?! )")
_ATX_RE = re.compile(r"^ {0,3}#{1,6}(?:[ \t]+|$)(.*)$")
_ATX_CLOSE_RE = re.compile(r"(?:^|[ \t]+)#+[ \t]*$")
_SETEXT_RE = re.compile(r"^ {0,3}(?:=+|-+)[ \t]*$")
_THEMATIC_RE = re.compile(r"^ {0,3}(?:(?:\* *){3,}|(?:- *){3,}|(?:_ *){3,})$")
_TICKS_RE = re.compile(r"`+")
_SPACE_RE = re.compile(r"[ \t\n]*")
_LINE_END_RE = re.compile(r"[ \t]*(?:\n|$)")
_UNDERSCORE_EMPHASIS_RE = re.compile(r"(?<!\w)(_{1,3})(?![_\s])(.+?)(?<![_\s])\1(?!\w)")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_REF_LABEL_RE = re.compile(r"\[((?:\\[\[\]\\]|[^\[\]\\]|\\(?![\[\]\\])){1,999})\]")
_ENTITY = r"&(?:#[0-9]{1,7}|#[xX][0-9a-fA-F]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});"
_ESCAPE_RE = re.compile(rf"\\([{re.escape(string.punctuation)}])|{_ENTITY}")
_HTML_RE = re.compile(
    r"<!--[\s\S]*?-->|</?[A-Za-z][A-Za-z0-9-]*"
    r"(?:\s+[A-Za-z_:][\w.:-]*(?:\s*=\s*(?:[^\s'\"=<>`]+|'[^']*'|\"[^\"]*\"))?)*"
    r"\s*/?>"
)
_MARKDOWN_SUFFIXES = {".md", ".markdown"}

_USERS_ROOT = "/" + "Users" + "/"
_HOME_ROOT = "/" + "home" + "/"
_LOCAL_PATH_RE = re.compile(rf"{_USERS_ROOT}|{_HOME_ROOT}|\b[A-Za-z]:[\\/](?i:users)[\\/]")
_INTERNAL_ID_RE = re.compile(r"\b(?:D-\d{3,}|F-\d{2,})\b")
_PERSONAL_EMAIL_RE = re.compile(r"(?i)(?:@(?:gmail|icloud)\.com(?![\w-]|\.[\w-])|\bbernalli@)")
_CANONICAL_EMAIL_RE = re.compile(
    rf"(?<![\w.!#$%&'*+/=?^_`{{|}}~@-]){re.escape(CANONICAL_SECURITY_EMAIL)}"
    r"(?![\w@-]|\.[\w-])"
)


def list_tracked_markdown_files(repo_root: Path) -> list[Path]:
    """Return sorted repo-relative paths for all git-tracked Markdown files."""
    out = subprocess.check_output(
        ["git", "-C", str(repo_root), "ls-files", "-z", "--",
         ":(icase)*.md", ":(icase)*.markdown"]
    )
    return sorted(Path(p) for p in out.decode("utf-8").split("\0") if p)


def _markdown_blocks(text: str) -> Iterator[tuple[int, str, Literal["paragraph", "atx", "setext"]]]:
    """Yield source line, text, and block type for non-code Markdown blocks."""
    # A None container is a block quote. A list item records its content indent.
    containers: list[int | None] = []
    fence = ""
    paragraph: list[str] = []
    start = 1
    in_comment = False
    for line_no, line in enumerate(text.replace("\r\n", "\n").replace("\r", "\n").split("\n"), 1):
        # Tabs in leading indentation advance to the next four-column stop.
        indent_end = len(line) - len(line.lstrip(" \t"))
        line = line[:indent_end].expandtabs(4) + line[indent_end:]
        matched = 0
        for indent in containers:
            if indent is None:
                quote = _QUOTE_RE.match(line)
                if quote is None:
                    break
                line = line[quote.end():]
            elif line.startswith(" " * indent) or not line.strip():
                line = line[indent:]
            else:
                break
            matched += 1

        changed_container = matched != len(containers)
        if fence and not changed_container:
            close = _FENCE_CLOSE_RE.match(line)
            if close and close[1].startswith(fence):
                fence = ""
            continue
        lazy_continuation = (
            changed_container and paragraph and line.strip() and not (fence or in_comment)
            and not (_QUOTE_RE.match(line) or _LIST_RE.match(line) or _ATX_RE.match(line)
                     or _FENCE_OPEN_RE.match(line) or _SETEXT_RE.match(line)
                     or _THEMATIC_RE.match(line) or line.lstrip().startswith("<!--"))
        )
        if lazy_continuation:
            paragraph.append(line)
            continue
        fence = ""
        if changed_container:
            del containers[matched:]
            in_comment = False

        while prefix := _QUOTE_RE.match(line) or (
            None if _THEMATIC_RE.fullmatch(line) else _LIST_RE.match(line)
        ):
            containers.append(None if ">" in prefix[0] else prefix.end())
            line = line[prefix.end():]
            changed_container = True

        if in_comment:
            in_comment = "-->" not in line
            continue
        opening = _FENCE_OPEN_RE.fullmatch(line)
        heading = _ATX_RE.fullmatch(line)
        comment = line.lstrip().startswith("<!--")
        if not changed_container and paragraph and _SETEXT_RE.fullmatch(line):
            yield start, "\n".join(paragraph), "setext"
            paragraph.clear()
            continue
        boundary = changed_container or opening or heading or comment or (
            not line.strip() or _THEMATIC_RE.fullmatch(line)
        )
        if boundary and paragraph:
            yield start, "\n".join(paragraph), "paragraph"
            paragraph.clear()
        if opening:
            fence = _FENCE_RUN_RE.match(opening[1])[0]
        elif heading:
            yield line_no, _ATX_CLOSE_RE.sub("", heading[1]).strip(), "atx"
        elif comment:
            in_comment = "-->" not in line
        elif line.strip() and not _THEMATIC_RE.fullmatch(line):
            if not paragraph:
                if line.startswith(("    ", "\t")):
                    continue
                start = line_no
            paragraph.append(line)
    if paragraph:
        yield start, "\n".join(paragraph), "paragraph"


def _unescape_markdown(text: str) -> str:
    return _ESCAPE_RE.sub(lambda match: match[1] or html.unescape(match[0]), text)


def _escaped_punctuation(text: str, i: int) -> bool:
    return text[i] == "\\" and i + 1 < len(text) and text[i + 1] in string.punctuation


def _link_destination(text: str, start: int) -> tuple[str, int] | None:
    """Read an angle-delimited or balanced bare destination, before its optional title."""
    if text.startswith("<", start):
        i = start + 1
        while i < len(text) and text[i] not in "<\n":
            if text[i] == ">":
                return _unescape_markdown(text[start + 1:i]), i + 1
            i += 2 if _escaped_punctuation(text, i) else 1
        return None

    depth = 0
    i = start
    while i < len(text) and ord(text[i]) > 32 and text[i] != "\x7f":
        if _escaped_punctuation(text, i):
            i += 2
            continue
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            if depth == 0:
                break
            depth -= 1
        i += 1
    if depth:
        return None
    return _unescape_markdown(text[start:i]), i


def _link_title_end(text: str, start: int) -> int | None:
    if start == len(text) or text[start] not in "\"'(":
        return None
    opener = text[start]
    closer = ")" if opener == "(" else opener
    i = start + 1
    while i < len(text):
        if text[i] == closer:
            return i + 1
        if text[i] == "(" and opener == "(":
            return None
        i += 2 if _escaped_punctuation(text, i) else 1
    return None


def _inline_destination(text: str, start: int) -> tuple[str, int] | None:
    dest_start = _SPACE_RE.match(text, start).end()
    parsed = _link_destination(text, dest_start)
    if parsed is None:
        return None
    destination, end = parsed
    close = _SPACE_RE.match(text, end).end()
    if text.startswith(")", close):
        return destination, close + 1
    if close > end and (title_end := _link_title_end(text, close)) is not None:
        close = _SPACE_RE.match(text, title_end).end()
        if text.startswith(")", close):
            return destination, close + 1
    return None


def _reference_definition(text: str, start: int) -> tuple[str, str, int] | None:
    label_start = start
    while label_start < start + 3 and text.startswith(" ", label_start):
        label_start += 1
    label = _REF_LABEL_RE.match(text, label_start)
    if not label or not label[1].strip() or not text.startswith(":", label.end()):
        return None
    dest_start = _SPACE_RE.match(text, label.end() + 1).end()
    parsed = _link_destination(text, dest_start)
    if parsed is None or parsed[1] == dest_start:
        return None
    destination, end = parsed
    end_of_line = _LINE_END_RE.match(text, end)
    title_start = _SPACE_RE.match(text, end).end()
    if title_start > end and (title_end := _link_title_end(text, title_start)) is not None:
        after_title = _LINE_END_RE.match(text, title_end)
        if after_title:
            return label[1], destination, after_title.end()
    if end_of_line:
        return label[1], destination, end_of_line.end()
    return None


def _reference_key(label: str) -> str:
    return " ".join(label.split()).casefold()


class _ExplicitAnchors(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.names: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.names.update(value for key, value in attrs if value and (
            key == "id" or (tag == "a" and key == "name")
        ))


def _scan_inlines(
    text: str, start: int, labels: set[str], links: list[tuple[int, str]], anchors: _ExplicitAnchors
) -> str:
    """Collect links and explicit anchors, and return text for heading slug generation."""
    parts: list[str] = []
    brackets: list[tuple[int, int, bool, int]] = []
    emphasis_ends: dict[int, int] = {}
    i = 0
    line = start
    while i < len(text):
        char = text[i]
        end = i + 1
        visible = char
        if escape := _ESCAPE_RE.match(text, i):
            visible = escape[1] or html.unescape(escape[0])
            end = escape.end()
        elif char == "`":
            opener = _TICKS_RE.match(text, i)
            end = opener.end()
            visible = opener[0]
            for closer in _TICKS_RE.finditer(text, end):
                if closer[0] == opener[0]:
                    visible = text[end:closer.start()].replace("\n", " ")
                    if visible.startswith(" ") and visible.endswith(" ") and visible.strip(" "):
                        visible = visible[1:-1]
                    end = closer.end()
                    break
        elif char == "<" and (tag := _HTML_RE.match(text, i)):
            anchors.feed(tag[0])
            end = tag.end()
            visible = ""
        elif char == "_":
            if i in emphasis_ends:
                end = emphasis_ends[i]
                visible = ""
            elif emphasis := _UNDERSCORE_EMPHASIS_RE.match(text, i):
                end = emphasis.end(1)
                emphasis_ends[emphasis.end(2)] = emphasis.end()
                visible = ""
        elif char == "[" or text.startswith("![", i):
            image = char == "!"
            end += image
            brackets.append((end, len(parts), image, len(links)))
            visible = text[i:end]
        elif char == "]" and brackets:
            label_start, part_index, image, first_nested_link = brackets.pop()
            inline = _inline_destination(text, end + 1) if text.startswith("(", end) else None
            label = _REF_LABEL_RE.match(text, end)
            key = _reference_key(label[1] if label else text[label_start:i])
            if not inline and key not in labels:
                parts.append(visible)
                i = end
                continue
            if image:
                del links[first_nested_link:]
            if inline:
                destination, end = inline
                links.append((line, destination))
            elif label:
                end = label.end()
            elif text.startswith("[]", end):
                end += 2
            parts[part_index] = ""
            visible = ""
            if not image:
                brackets = [bracket for bracket in brackets if bracket[2]]
        parts.append(visible)
        line += text.count("\n", i, end)
        i = end
    return "".join(parts)


def _markdown_parts(text: str) -> tuple[list[tuple[int, str]], set[str]]:
    links: list[tuple[int, str]] = []
    names = _ExplicitAnchors()
    labels: set[str] = set()
    blocks: list[tuple[int, str, bool]] = []
    for line, block, kind in _markdown_blocks(text):
        offset = 0
        while kind != "atx" and (ref := _reference_definition(block, offset)):
            label, destination, end = ref
            links.append((line, destination))
            labels.add(_reference_key(label))
            line += block.count("\n", offset, end)
            offset = end
        if offset < len(block):
            blocks.append((line, block[offset:], kind != "paragraph"))

    slugs: set[str] = set()
    next_suffix: dict[str, int] = {}
    for line, block, heading in blocks:
        visible = _scan_inlines(block, line, labels, links, names)
        if heading:
            visible = visible.lower().replace("\n", " ").strip()
            base = re.sub(r"[^\w -]", "", visible).replace(" ", "-")
            slug = base
            suffix = next_suffix.get(base, 1)
            while slug in slugs:
                slug = f"{base}-{suffix}"
                suffix += 1
            slugs.add(slug)
            next_suffix[base] = suffix
    links.sort(key=lambda link: link[0])
    return links, slugs | names.names


def extract_markdown_links(text: str) -> list[tuple[int, str]]:
    """Extract source line and destination from inline links, images, and reference defs."""
    return _markdown_parts(text)[0]


def _matches_path_case(root: Path, path: Path) -> bool:
    """Check every component against the checkout's spelling, even on macOS."""
    parent = root
    for component in path.relative_to(root).parts:
        if not any(child.name == component for child in parent.iterdir()):
            return False
        parent /= component
    return True


def validate_relative_link(
    repo_root: Path,
    md_rel: Path,
    raw_target: str,
    anchors: dict[Path, set[str]] | None = None,
) -> str | None:
    """Return an error message if a relative link target is invalid, else None."""
    if raw_target.lower().startswith("file:") or re.match(r"^[A-Za-z]:[\\/]", raw_target):
        return f"{md_rel}: local file URL: {raw_target}"
    if not raw_target or raw_target.startswith("//") or _SCHEME_RE.match(raw_target):
        return None

    before_fragment, _, encoded_fragment = raw_target.partition("#")
    fragment = unquote(encoded_fragment)
    path = unquote(before_fragment.partition("?")[0])
    root = repo_root.resolve()
    base = root if path.startswith("/") else root / md_rel.parent
    unresolved = base / path.lstrip("/") if path else root / md_rel
    try:
        candidate = unresolved.resolve()
        if not candidate.is_relative_to(root):
            return f"{md_rel}: target escapes repository root: {raw_target}"
        if not candidate.exists() or not _matches_path_case(root, candidate):
            return f"{md_rel}: broken relative link: {raw_target}"
        if (unresolved != candidate and ".." not in unresolved.parts
                and not _matches_path_case(root, unresolved)):
            return f"{md_rel}: broken relative link: {raw_target}"
        if (fragment and candidate.is_file() and candidate.suffix.lower() in _MARKDOWN_SUFFIXES
                and fragment.lower() != "top"):
            if anchors is None:
                anchors = {}
            if candidate not in anchors:
                anchors[candidate] = _markdown_parts(candidate.read_text(encoding="utf-8"))[1]
            if fragment not in anchors[candidate]:
                return f"{md_rel}: missing Markdown anchor: {raw_target}"
    except (OSError, RuntimeError, ValueError) as error:
        return f"{md_rel}: cannot resolve relative link: {raw_target} ({error})"
    return None


def find_pattern_violations(text: str, pattern: re.Pattern[str]) -> list[tuple[int, str]]:
    """Return (line_number, matched_text) for every match across all lines."""
    hits: list[tuple[int, str]] = []
    for idx, line in enumerate(text.splitlines(), 1):
        for match in pattern.finditer(unquote(_unescape_markdown(line))):
            hits.append((idx, match.group(0)))
    return hits


def _markdown_path(root: Path, rel: Path) -> Path:
    path = (root / rel).resolve()
    if not path.is_relative_to(root):
        raise ValueError("Markdown file escapes repository root")
    if path.suffix.lower() not in _MARKDOWN_SUFFIXES:
        raise ValueError("Markdown file points to a non-Markdown path")
    return path


def _archived_changelog_links(text: str, links: list[tuple[int, str]]) -> set[tuple[int, str]]:
    """Match historical targets to explicit repository permalinks for the same release."""
    archives = {target for _, target in links if target.startswith("https://github.com/")}
    releases = {}
    version = None
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith("## "):
            heading = re.match(r"## \[(\d+\.\d+\.\d+)\]", line)
            version = heading[1] if heading else None
        releases[number] = version
    base = "https://github.com/glaux-eth/pq-stark-prover"
    return {
        (number, target) for number, target in links
        if (version := releases.get(number)) and ".." not in Path(target).parts
        and any(f"{base}/{kind}/v{version}/{target}" in archives for kind in ("blob", "tree"))
    }


def find_broken_links(repo_root: Path, rel_files: list[Path]) -> list[str]:
    """Check all relative Markdown links in rel_files under repo_root."""
    errors: list[str] = []
    documents: dict[Path, list[tuple[int, str]]] = {}
    archived: set[tuple[int, str]] = set()
    anchors: dict[Path, set[str]] = {}
    root = repo_root.resolve()
    for rel in rel_files:
        try:
            path = _markdown_path(root, rel)
            text = path.read_text(encoding="utf-8")
            documents[rel], anchors[path] = _markdown_parts(text)
            if rel == Path("CHANGELOG.md"):
                archived = _archived_changelog_links(text, documents[rel])
        except (OSError, RuntimeError, ValueError) as error:
            errors.append(f"{rel}: {error}")
    for rel, links in documents.items():
        for line_no, target in links:
            err = validate_relative_link(root, rel, target, anchors)
            if (rel == Path("CHANGELOG.md") and (line_no, target) in archived
                    and err == f"{rel}: broken relative link: {target}"):
                continue
            if err is not None:
                errors.append(f"line {line_no}: {err}")
    return errors


def find_hygiene_violations(
    repo_root: Path, rel_files: list[Path], pattern: re.Pattern[str]
) -> list[str]:
    """Return formatted hygiene violations matching pattern across rel_files."""
    errors: list[str] = []
    root = repo_root.resolve()
    for rel in rel_files:
        try:
            text = _markdown_path(root, rel).read_text(encoding="utf-8")
        except (OSError, RuntimeError, ValueError) as error:
            errors.append(f"{rel}: {error}")
            continue
        for line_no, token in find_pattern_violations(text, pattern):
            errors.append(f"{rel}:{line_no}: {token}")
    return errors


def find_security_email_issues(repo_root: Path, rel_files: list[Path]) -> list[str]:
    """Ensure canonical security email is present in SECURITY.md and no personal emails leak."""
    errors = find_hygiene_violations(repo_root, rel_files, _PERSONAL_EMAIL_RE)
    rel = Path("SECURITY.md")
    try:
        security_md = _markdown_path(repo_root.resolve(), rel)
        content = security_md.read_text(encoding="utf-8")
    except FileNotFoundError:
        errors.append("SECURITY.md: file is missing")
    except (OSError, RuntimeError, ValueError) as error:
        errors.append(f"SECURITY.md: {error}")
    else:
        if not _CANONICAL_EMAIL_RE.search(_unescape_markdown(content)):
            errors.append(f"SECURITY.md: missing canonical email {CANONICAL_SECURITY_EMAIL}")
    return errors


def has_readme_attribution_footer(text: str) -> bool:
    """Return True when README text ends with the author line and AI-assistance line."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    return _README_ATTRIBUTION_FOOTER_RE.search(normalized) is not None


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

    def test_readme_ends_with_attribution_footer(self) -> None:
        text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertTrue(
            has_readme_attribution_footer(text),
            "README.md must end with the author line followed by the AI-assistance line",
        )


class CheckerSelfTest(unittest.TestCase):
    def test_readme_attribution_footer_guard(self) -> None:
        valid = (
            "# Repo\n\n---\n\n"
            "Author: Example Author ([@bernalli](https://github.com/bernalli))\n\n"
            "AI tools assisted with implementation and review.\n"
        )
        self.assertTrue(has_readme_attribution_footer(valid))
        self.assertTrue(has_readme_attribution_footer(valid.replace("\n", "\r\n")))
        self.assertFalse(
            has_readme_attribution_footer(
                "# Repo\n\nAuthor: Example Author ([@bernalli](https://github.com/bernalli))\n"
            )
        )
        self.assertFalse(
            has_readme_attribution_footer(
                "AI tools assisted with implementation and review.\n\n"
                "Author: Example Author ([@bernalli](https://github.com/bernalli))\n"
            )
        )
        self.assertFalse(
            has_readme_attribution_footer(
                "# Repo\n\nAI tools assisted with implementation and review.\n"
            )
        )
        self.assertFalse(
            has_readme_attribution_footer(
                "# Repo\n\nAuthor:   ([@bernalli](https://github.com/bernalli))\n\n"
                "AI tools assisted with implementation and review.\n"
            )
        )

    def test_multiline_references_and_images(self) -> None:
        text = (
            "[full][photo] ![photo][] [photo]\n\n"
            "[photo]:\n  <missing image.png>\n  \"caption\"\n"
            "[multi\nline]: missing-multi.md\n"
            r"[escaped\]]: missing-escaped.md" "\n"
            r"[escaped-dest]: file\(1\).png" "\n"
            "[entity]: a&amp;b.png\n"
            "> [quoted]: missing-quoted.md\n"
            "- [listed]: missing-listed.md\n"
            "\n[before-setext]: missing-before-setext.md\nHeading\n---\n"
        )
        self.assertEqual(extract_markdown_links(text), [
            (3, "missing image.png"), (6, "missing-multi.md"),
            (8, "missing-escaped.md"), (9, "file(1).png"), (10, "a&b.png"),
            (11, "missing-quoted.md"), (12, "missing-listed.md"), (14, "missing-before-setext.md"),
        ])

    def test_inline_links_distinguish_markup_from_literals(self) -> None:
        text = (
            r"\[escaped opener](fake.md) [escaped \] bracket](real.md)" "\n"
            "A [multiline\nlabel](\n  <file with spaces.md>\n  \"title ](fake.md)\"\n)\n"
            "[![nested image](picture.png)](file.md)\n"
            "[backtick destination](file`name`.md)\n"
            "[title](a.md 'title [example](fake.md)')\n"
            "[angle title](<b.md> 'with ) [example](fake.md)')\n"
            "[invalid](missing.md unquoted) and [valid](c.md)\n"
            "[invalid](<unterminated.md>\n\n"
            "> [quoted\ncontinuation](quote.md)\n\n"
            "- [list\ncontinuation](list.md)\n\n"
            "![alt with [link](fake.md)](photo.png)\n"
        )
        self.assertEqual([target for _, target in extract_markdown_links(text)], [
            "real.md", "file with spaces.md", "picture.png", "file.md", "file`name`.md",
            "a.md", "b.md", "c.md", "quote.md", "list.md", "photo.png",
        ])

    def test_code_boundaries_preserve_following_links(self) -> None:
        text = (
            r"\` [escaped tick](real.md) `" "\n\n"
            "`` a ` [fake](inline.md)\ncontinued `` [after](after-inline.md)\n\n"
            "> ````markdown\n> ```\n> [fake](quoted.md)\n> ````\n"
            "> [after](after-quote.md)\n\n"
            "- ~~~md\n  [fake](listed.md)\n  ~~~\n  [after](after-list.md)\n\n"
            "```bad`info\n[valid](after-invalid-fence.md)\n\n"
            "`\n# [heading](heading.md) `\n"
            "[next](next.md)\n"
        )
        self.assertEqual([target for _, target in extract_markdown_links(text)], [
            "real.md", "after-inline.md", "after-quote.md", "after-list.md",
            "after-invalid-fence.md", "heading.md", "next.md",
        ])

    def test_archived_changelog_target_requires_matching_release_and_path(self) -> None:
        text = (
            "## [Unreleased]\n"
            "[archive](https://github.com/glaux-eth/pq-stark-prover/blob/v1.0.0/old.md)\n"
            "[current](old.md)\n"
            "## [1.0.0]\n[old](old.md) [other](other.md)\n"
            "## [0.9.0]\n[wrong version](old.md)\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "CHANGELOG.md").write_text(text, encoding="utf-8")
            self.assertEqual(find_broken_links(root, [Path("CHANGELOG.md")]), [
                "line 3: CHANGELOG.md: broken relative link: old.md",
                "line 5: CHANGELOG.md: broken relative link: other.md",
                "line 7: CHANGELOG.md: broken relative link: old.md",
            ])

    def test_link_paths_queries_and_fragments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            source = root / "README.md"
            source.write_text(
                "# Cafe\N{LATIN SMALL LETTER E WITH ACUTE}\n\n"
                "[ok](?view=1#cafe%C3%A9)\n"
                "[broken](#missing)\n"
                "[ok](/guide.md?x=/../#repeat-1)\n"
                "[ok](guide.md#custom)\n"
                "[ok](guide.md#setext-title)\n"
                "[broken](guide.md#fake)\n"
                "[ok](file%23name%3F.md?view=1#present)\n"
                "[broken](missing.md?view=1#section)\n"
                "[external](//example.invalid/path)\n"
                "[escape](%2e%2e/outside.md?view=1)\n"
                "[escape](linked-dir/outside.md)\n"
                "[local](file:///tmp/fixture.md)\n",
                encoding="utf-8",
            )
            (root / "guide.md").write_text(
                "# Repeat\n# Repeat\n\n<a name='custom'></a>\n\nSetext Title\n---\n\n"
                "```\n# Fake\n```\n", encoding="utf-8"
            )
            (root / "file#name?.md").write_text("# Present\n", encoding="utf-8")
            (Path(tmp) / "outside.md").write_text("", encoding="utf-8")
            (root / "linked-dir").symlink_to(tmp, target_is_directory=True)
            self.assertEqual(find_broken_links(root, [Path("README.md")]), [
                "line 4: README.md: missing Markdown anchor: #missing",
                "line 8: README.md: missing Markdown anchor: guide.md#fake",
                "line 10: README.md: broken relative link: missing.md?view=1#section",
                "line 12: README.md: target escapes repository root: %2e%2e/outside.md?view=1",
                "line 13: README.md: target escapes repository root: linked-dir/outside.md",
                "line 14: README.md: local file URL: file:///tmp/fixture.md",
            ])

    def test_links_require_the_target_paths_exact_case(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Docs").mkdir()
            (root / "Docs" / "Guide.md").touch()
            source = Path("README.md")
            (root / source).write_text(
                "[ok](Docs/Guide.md) [wrong dir](docs/Guide.md) [wrong file](Docs/guide.md)\n",
                encoding="utf-8",
            )
            self.assertEqual(find_broken_links(root, [source]), [
                "line 1: README.md: broken relative link: docs/Guide.md",
                "line 1: README.md: broken relative link: Docs/guide.md",
            ])

    def test_hygiene_rejects_encoded_leaks_and_canonical_email_substrings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            content = (
                "[encoded](%2Fhome%2Fexample%2Frepo)\n"
                "Example &#47;Users/example/repo and C:\\Users\\example\\repo\n"
                "References D&#45;123 and F%2D42.\n"
                "Contact other-glaux-eth@protonmail.com or glaux-eth@protonmail.com.invalid.\n"
                "Contact someone&#64;gmail.com.\n"
            )
            docs = [Path("SECURITY.md")]
            (root / docs[0]).write_text(content, encoding="utf-8")
            self.assertEqual(len(find_hygiene_violations(root, docs, _LOCAL_PATH_RE)), 3)
            self.assertEqual(len(find_hygiene_violations(root, docs, _INTERNAL_ID_RE)), 2)
            self.assertEqual(len(find_security_email_issues(root, docs)), 2)

    def test_link_checker_catches_broken_and_ignores_excluded_forms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "real.md").write_text("# Section\n", encoding="utf-8")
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
                "[ref-ok][r1]\n\n"
                "[r1]: docs/real.md\n",
                encoding="utf-8",
            )
            self.assertEqual(find_broken_links(root, [Path("README.md")]), [])

            (root / "docs" / "bad.md").write_text(
                "[missing](nope.md)\n"
                "A [multiline\n"
                "link](missing-multi.md) here.\n"
                "[escape](../../outside.md)\n\n"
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
                f"cd {_USERS_ROOT}example/repo\n"
                f"cd {_HOME_ROOT}example/repo\n"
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
