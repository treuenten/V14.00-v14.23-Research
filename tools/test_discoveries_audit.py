#!/usr/bin/env python3
"""Tests for tools/discoveries_audit.py.

They keep the dated grades on findings/state/DISCOVERIES.md pinned to the raw
beacon lines: editing a capture, retagging a row or adding a runtime row
without an audit entry fails here. Offline and read-only.
"""

import contextlib
import io
from pathlib import Path
import tempfile
import unittest

from tools import discoveries_audit as audit

DOC = audit.ROOT / "findings" / "DISCOVERIES_AUDIT_2026-12-11.md"


class ParserTests(unittest.TestCase):
    def test_reads_fact_and_source_columns(self):
        table = audit.rows()
        self.assertGreater(len(table), 150)
        socket_row = next(r for r in table if "socket(AF_ROUTE=17" in r.fact)
        self.assertEqual(socket_row.source, "live r2 = 0x10")
        self.assertTrue(socket_row.runtime)

    def test_escaped_pipes_stay_in_one_cell(self):
        row = next(r for r in audit.rows() if "mmap(PROT_RWX) WORKS" in r.fact)
        self.assertIn(r"MAP_ANON\|MAP_PRIVATE", row.fact)
        self.assertEqual(row.source, "live UDP data PID 85")

    def test_static_rows_are_not_runtime(self):
        row = next(r for r in audit.rows() if r.fact.startswith("__sysctl=202"))
        self.assertFalse(row.runtime)

    def test_source_column_found_by_header(self):
        # The mitigations table puts Source in the third column.
        row = next(r for r in audit.rows() if "SMAP OFF" in r.fact)
        self.assertEqual(row.source, "collab")


class AuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results, cls.unaudited = audit.run()

    def test_every_entry_holds(self):
        for result in self.results:
            with self.subTest(row=result.entry.key):
                self.assertEqual(result.problems, [])

    def test_every_runtime_row_is_audited(self):
        self.assertEqual(self.unaudited, [])

    def test_verdict_counts(self):
        self.assertEqual(audit.summary(self.results),
                         {"PROVEN": 8, "PARTIAL": 12, "CONTRADICTED": 1, "REPORTED": 67})

    def test_reported_and_partial_rows_say_why(self):
        for result in self.results:
            if result.entry.verdict != "PROVEN":
                with self.subTest(row=result.entry.key):
                    self.assertGreater(len(result.entry.note), 20)

    def test_calibration_swap_is_contradicted(self):
        ok, detail = audit.calibration_orientation()()
        self.assertTrue(ok, detail)
        self.assertIn("string>dash (swapped) 0 PID", detail)

    def test_doc_carries_current_table(self):
        self.assertIn(audit.markdown(self.results), DOC.read_text(encoding="utf-8"))


class DriftTests(unittest.TestCase):
    """--check must catch a retagged row and a new unaudited runtime row."""

    def _run_on(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "DISCOVERIES.md"
            path.write_text(text, encoding="utf-8")
            return audit.run(path)

    def test_retagged_row_fails(self):
        text = audit.DISCOVERIES.read_text(encoding="utf-8")
        text = text.replace("[REPORTED 2026-12-11] **UDP exfiltration",
                            "[PROVEN 2026-12-11] **UDP exfiltration", 1)
        results, _ = self._run_on(text)
        bad = [r for r in results if r.problems]
        self.assertEqual([r.entry.key for r in bad], ["UDP exfiltration from ROP chain WORKS"])

    def test_new_runtime_row_fails(self):
        text = audit.DISCOVERIES.read_text(encoding="utf-8")
        marker = "| [PARTIAL 2026-12-11] 400-pair mode"
        text = text.replace(marker, "| **made-up fact** | live UDP data | 2026-12-12 |\n"
                            + marker, 1)
        _, unaudited = self._run_on(text)
        self.assertEqual(len(unaudited), 1)
        self.assertIn("made-up fact", unaudited[0])

    def test_check_exit_code(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(audit.main(["--check"]), 0)


if __name__ == "__main__":
    unittest.main()
