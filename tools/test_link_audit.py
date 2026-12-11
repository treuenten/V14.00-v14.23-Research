#!/usr/bin/env python3
"""Tests for tools/link_audit.py.

The headline test pins the working tree: every path-like intra-repo Markdown
link must resolve to a file that exists. The rest verify the heuristic that
tells a real repo path apart from a C++/JS snippet that merely looks like a
Markdown link, and prove the checker actually catches a broken link on a
synthetic tree. Offline.
"""

import os
import tempfile
import unittest
from pathlib import Path

from tools import link_audit as la


class RepoTreeTests(unittest.TestCase):
    def test_no_broken_links_in_tree(self):
        broken = la.find_broken_links()
        self.assertEqual(
            broken, [], "broken intra-repo Markdown link(s): "
            + "; ".join(f"{b.source}:{b.line} -> {b.target}" for b in broken),
        )


class PathHeuristicTests(unittest.TestCase):
    def test_accepts_real_paths(self):
        self.assertTrue(la._is_path_like("KERNEL_SYMBOL_CROSSCHECK_2026-12-11.md"))
        self.assertTrue(la._is_path_like("../firmware/offsets/14.00.js"))
        self.assertTrue(la._is_path_like("findings/state/DISCOVERIES.md"))
        self.assertTrue(la._is_path_like("tools/link_audit.py"))

    def test_rejects_external(self):
        self.assertFalse(la._is_path_like("https://example.com/x"))
        self.assertFalse(la._is_path_like("mailto:someone@example.com"))

    def test_rejects_code_snippets(self):
        # These are C++/JS snippets in prose, not links.
        self.assertFalse(la._is_path_like("vector<Client&>"))
        self.assertFalse(la._is_path_like("42,fl"))
        self.assertFalse(la._is_path_like("self, x"))
        self.assertFalse(la._is_path_like("auto&"))

    def test_rejects_bare_anchor_and_empty(self):
        self.assertFalse(la._is_path_like(""))
        # A bare word with no slash and no extension is not a path.
        self.assertFalse(la._is_path_like("section"))


class StripCodeTests(unittest.TestCase):
    def test_fenced_block_removed(self):
        text = "a [x](foo.md)\n```\n[y](bar.md)\n```\n[z](baz.md)"
        lines = la._strip_code(text)
        joined = "\n".join(lines)
        self.assertIn("[x](foo.md)", joined)
        self.assertIn("[z](baz.md)", joined)
        self.assertNotIn("bar.md", joined)

    def test_inline_span_blanked(self):
        text = "see `[y](bar.md)` but [x](foo.md) is real"
        joined = "\n".join(la._strip_code(text))
        self.assertNotIn("bar.md", joined)
        self.assertIn("foo.md", joined)


class DetectionTests(unittest.TestCase):
    def test_detects_broken_and_passes_good(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "real.md").write_text("ok", encoding="utf-8")
            (root / "doc.md").write_text(
                "good [r](real.md)\n"
                "bad [m](missing.md)\n"
                "code [c](vector<Foo&>)\n"
                "ext [e](https://example.com)\n",
                encoding="utf-8",
            )
            broken = la.find_broken_links(root)
            self.assertEqual(len(broken), 1)
            self.assertEqual(broken[0].target, "missing.md")
            self.assertEqual(broken[0].source, "doc.md")

    def test_anchor_stripped_before_resolve(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "real.md").write_text("ok", encoding="utf-8")
            (root / "doc.md").write_text("[r](real.md#a-heading)\n", encoding="utf-8")
            self.assertEqual(la.find_broken_links(root), [])


if __name__ == "__main__":
    unittest.main()
