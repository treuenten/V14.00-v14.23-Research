#!/usr/bin/env python3
"""Audit intra-repository Markdown links and flag ones whose target file is
missing.

Many docs in ``findings/`` and elsewhere link to other committed files with a
repo-relative path, e.g. ``[the audit](KERNEL_SYMBOL_CROSSCHECK_2026-12-11.md)``
or ``[offsets](../firmware/offsets/14.00.js)``. When a file is renamed or
deleted, those links rot silently. This tool resolves every path-like Markdown
link against the working tree and reports the dead ones so ``--check`` can keep
the docs honest.

What counts as a *path-like* link (and so is checked):

  * a ``[text](target)`` link whose ``target`` is relative (no scheme), and
  * whose target, after stripping any ``#anchor``, either ends in a known
    file extension or contains a ``/``, and
  * contains no code punctuation (``(){}<>&;,`` or whitespace).

The last rule is deliberately conservative: embedded C++/JS snippets in prose
produce bracket-paren sequences such as ``vector<Client&>`` or ``arr[42,fl]``
that look like Markdown links but are code, not links. Excluding targets with
code punctuation drops those false positives without discarding any genuine
repo path (repo paths do not contain those characters). Fenced code blocks
(```` ``` ````) and inline code spans are skipped entirely.

External links (``http(s)://``, ``mailto:`` …) and pure ``#anchor`` links are
out of scope; this tool only checks that a referenced *file in the repo* exists,
not that an anchor within it resolves.

Offline and read-only.

Usage::

    python tools/link_audit.py            # summary + any broken links
    python tools/link_audit.py --json
    python tools/link_audit.py --markdown # table for a report
    python tools/link_audit.py --check    # exit 1 if any link is broken
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# File extensions that mark a target as a real repo path even without a slash.
PATH_EXTENSIONS = (
    ".md", ".py", ".js", ".ts", ".csv", ".tsv", ".json", ".txt", ".c", ".h",
    ".cpp", ".cc", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".sh", ".html",
    ".yml", ".yaml", ".elf", ".bin", ".pdf", ".toml", ".cfg", ".ini",
)

EXTERNAL_PREFIXES = ("http://", "https://", "mailto:", "ftp://", "tel:", "data:")

# Code punctuation that never appears in a repo path but is common in the
# C++/JS snippets that masquerade as links inside prose.
CODE_PUNCT = set("(){}<>&;, \t")

_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


@dataclass(frozen=True)
class BrokenLink:
    source: str  # repo-relative path of the doc holding the link
    line: int
    target: str  # the link target as written
    resolved: str  # repo-relative resolved path that is missing


def _iter_markdown_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        if os.sep + ".git" in dirpath or dirpath.endswith(os.sep + ".git"):
            dirnames[:] = [d for d in dirnames if d != ".git"]
            continue
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            if name.endswith(".md"):
                yield Path(dirpath) / name


def _strip_code(text: str) -> list[str]:
    """Return the document's lines with fenced code blocks removed and inline
    code spans blanked, so links inside code are never parsed."""
    out: list[str] = []
    in_fence = False
    for line in text.split("\n"):
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            out.append("")
            continue
        if in_fence:
            out.append("")
            continue
        # Blank inline code spans (`...`) so a link inside one is ignored.
        out.append(re.sub(r"`[^`]*`", lambda m: " " * len(m.group(0)), line))
    return out


def _is_path_like(target: str) -> bool:
    if not target:
        return False
    low = target.lower()
    if low.startswith(EXTERNAL_PREFIXES):
        return False
    if any(c in CODE_PUNCT for c in target):
        return False
    return low.endswith(PATH_EXTENSIONS) or "/" in target


def find_broken_links(root: Path = ROOT) -> list[BrokenLink]:
    broken: list[BrokenLink] = []
    for path in _iter_markdown_files(root):
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(_strip_code(text), start=1):
            for match in _LINK_RE.finditer(line):
                raw = match.group(1).strip()
                # Drop an optional "title" after the URL: [x](path "title").
                if " " in raw:
                    raw = raw.split()[0]
                # Angle-bracket form <path>.
                if raw.startswith("<") and raw.endswith(">"):
                    raw = raw[1:-1]
                target = raw.split("#", 1)[0]
                if not _is_path_like(target):
                    continue
                resolved = (path.parent / target).resolve()
                if not resolved.exists():
                    broken.append(
                        BrokenLink(
                            source=str(path.relative_to(root)),
                            line=lineno,
                            target=target,
                            resolved=os.path.relpath(resolved, root),
                        )
                    )
    broken.sort(key=lambda b: (b.source, b.line, b.target))
    return broken


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit intra-repo Markdown links.")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument("--check", action="store_true", help="exit 1 if broken")
    args = parser.parse_args(argv)

    broken = find_broken_links()

    if args.json:
        print(json.dumps([b.__dict__ for b in broken], indent=2))
    elif args.markdown:
        print("| Source | Line | Target |")
        print("| --- | --- | --- |")
        for b in broken:
            print(f"| `{b.source}` | {b.line} | `{b.target}` |")
    else:
        if not broken:
            print("No broken intra-repo Markdown links.")
        else:
            print(f"{len(broken)} broken intra-repo Markdown link(s):")
            for b in broken:
                print(f"  {b.source}:{b.line} -> {b.target}")

    if args.check and broken:
        print(f"FAIL: {len(broken)} broken link(s)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
