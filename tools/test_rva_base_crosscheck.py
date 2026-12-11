#!/usr/bin/env python3
"""Tests for tools/rva_base_crosscheck.py.

They pin the absolute<->RVA arithmetic consistency of the 14.22 unslid kernel
addresses across the docs: every line that states a full unslid absolute and a
labelled RVA must satisfy (absolute & 0xffffffff) - 0x80210000 == RVA unless the
line visibly documents the divergence. They also regression-guard the four
base-confusion corrections applied 2026-12-11 (rootvnode / pidhashtbl / allproc
RVAs in the live status docs, and the maxcpus OID base VA in STATE.md), so a
future edit cannot silently reintroduce a wrong value. Documentation consistency
only -- proves nothing about hardware. Offline.
"""

from pathlib import Path
import unittest

from tools import rva_base_crosscheck as rx

REPORT = rx.ROOT / "findings" / "RVA_BASE_CROSSCHECK_2026-12-11.md"


class ArithmeticTests(unittest.TestCase):
    """Unit checks of the identity itself, independent of the corpus scan."""

    def test_canonical_identity(self):
        for name, (abs_va, good, bad) in rx.CANONICAL.items():
            with self.subTest(symbol=name):
                self.assertEqual((abs_va & 0xFFFFFFFF) - rx.TEXT_BASE, good)
                if bad is not None:
                    self.assertNotEqual(good, bad)

    def test_base_confusion_reproduces_wrong_values(self):
        # The three 0x82210000-base-confused globals: subtracting the wrong base
        # (off by 0x2000000) reproduces exactly the historical wrong literals.
        for name in ("rootvnode", "pidhashtbl", "allproc"):
            abs_va, good, bad = rx.CANONICAL[name]
            with self.subTest(symbol=name):
                self.assertEqual((abs_va & 0xFFFFFFFF) - 0x82210000, bad)
                self.assertEqual(good - bad, 0x2000000)


class ScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (
            cls.checked,
            cls.failures,
            cls.documented,
            cls.multi,
            cls.allowlisted,
        ) = rx.scan()

    def test_check_entry_point_passes(self):
        self.assertEqual(rx.main(["--check"]), 0)

    def test_no_violations(self):
        self.assertEqual(
            self.failures,
            [],
            [
                f"{f[0]}:{f[1]} abs=0x{f[2]:x} stated=0x{f[3]:x} computed=0x{f[4]:x}"
                for f in self.failures
            ],
        )

    def test_meaningful_coverage(self):
        # Guards against the regex/window silently matching nothing if the docs
        # or patterns change. Actual count at introduction was 28.
        self.assertGreaterEqual(len(self.checked), 24)

    def test_every_checked_line_satisfies_identity(self):
        for rel, ln, a, r in self.checked:
            with self.subTest(loc=f"{rel}:{ln}"):
                self.assertEqual((a & 0xFFFFFFFF) - rx.TEXT_BASE, r)

    def test_no_canonical_absolute_in_failures(self):
        canon_abs = {abs_va for abs_va, _, _ in rx.CANONICAL.values()}
        for rel, ln, a, r, computed in self.failures:
            self.assertNotIn(a, canon_abs, f"{rel}:{ln}")


class CorrectionRegressionTests(unittest.TestCase):
    """The four 2026-12-11 base-confusion corrections must stay applied."""

    def _text(self, rel):
        return (rx.ROOT / rel).read_text(encoding="utf-8")

    def test_status_doc_has_corrected_rvas(self):
        t = self._text("findings/state/STATUS.md")
        self.assertIn("rootvnode: 0x3E3B510", t)
        self.assertIn("pidhashtbl: 0x35B9E38, allproc: 0x35B9EA0", t)

    def test_discoveries_doc_has_corrected_rvas(self):
        t = self._text("findings/state/DISCOVERIES.md")
        self.assertIn("rootvnode: 0x3E3B510", t)
        self.assertIn("pidhashtbl: 0x35B9E38, allproc: 0x35B9EA0", t)

    def test_kaslr_guide_flags_pidhashtbl_allproc_discrepancy(self):
        t = self._text("kernel-recon/KASLR_OFFSETS_POINTERS_GUIDE.md")
        self.assertIn("gives `0x35B9E38`", t)
        self.assertIn("gives `0x35B9EA0`", t)

    def test_state_doc_has_corrected_oid_va(self):
        t = self._text("findings/state/STATE.md")
        # maxcpus oid base VA, consistent with RVA 0x290f8c0 under base 0x80210000.
        self.assertIn("VA 0xffffffff82b1f8c0", t)


class ReportTests(unittest.TestCase):
    def test_report_exists_and_matches_current_summary(self):
        self.assertTrue(REPORT.is_file(), f"missing report: {REPORT}")
        self.assertIn(rx.summary(), REPORT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
