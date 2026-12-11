#!/usr/bin/env python3
"""Regression test for the __stack_chk_guard unslid RVA arithmetic.

The KASLR derivation records `__stack_chk_guard`'s unslid RVA as
`CHK_GUARD_UNSLID - TEXT_BASE`. Several files stated this as `0x39AC310`, an
arithmetic error (an A/4 digit transposition): the correct value is

    0xffffffff83b5c310 - 0xffffffff80210000 = 0x394C310

The RVA literal is informational only -- the runtime derives the slide from
CHK_GUARD_UNSLID and TEXT_BASE directly -- but it is quoted in comments and
findings, so this test pins the arithmetic and guards against the stale value
reappearing. Both operands are committed ground truth read straight from
kernel.js, so the expected RVA is computed, not hardcoded alongside them.
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNEL_JS = os.path.join(ROOT, "exploit", "native", "kernel.js")

CORRECT_RVA = 0x394C310

# Files that quote the RVA and must carry the corrected value.
RVA_FILES = (
    os.path.join("exploit", "native", "kernel.js"),
    os.path.join("findings", "state", "DISCOVERIES.md"),
    os.path.join("findings", "kernel", "insane_ideas_BANK_2026-12-07.md"),
)


class KaslrGuardRvaTest(unittest.TestCase):
    def test_rva_matches_committed_operands(self):
        src = open(KERNEL_JS, encoding="utf-8").read()
        m_guard = re.search(
            r"const CHK_GUARD_UNSLID = (0x[0-9A-Fa-f]+)n;", src
        )
        m_base = re.search(r"const TEXT_BASE = (0x[0-9A-Fa-f]+)n;", src)
        self.assertIsNotNone(m_guard, "CHK_GUARD_UNSLID constant not found")
        self.assertIsNotNone(m_base, "TEXT_BASE constant not found")
        guard = int(m_guard.group(1), 16)
        base = int(m_base.group(1), 16)
        self.assertEqual(
            guard - base,
            CORRECT_RVA,
            "RVA arithmetic drifted from the committed operands",
        )

    def test_corrected_value_present(self):
        # Each file that quotes the RVA must carry the corrected value. The
        # stale 0x39AC310 may still appear inside a dated "was ..." correction
        # note (kept for history), so this asserts presence of the correct
        # value rather than absence of the old one; the arithmetic test above
        # is the authoritative guard against the wrong value being asserted.
        for rel in RVA_FILES:
            path = os.path.join(ROOT, rel)
            text = open(path, encoding="utf-8").read().lower()
            self.assertIn(
                "0x394c310",
                text,
                "corrected RVA 0x394C310 missing from %s" % rel,
            )


if __name__ == "__main__":
    unittest.main()
