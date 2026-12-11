#!/usr/bin/env python3
"""Tests for tools/readme_claims_audit.py.

These pin the audit to the committed captures: if a cited raw file is edited so
that a verdict would change, the matching test names the stale claim instead of
passing silently. Offline and read-only.
"""

import contextlib
import io
import unittest

from tools import readme_claims_audit as audit


class BeaconParserTests(unittest.TestCase):
    def test_parses_tag_time_and_rest(self):
        beacons = list(audit.beacons(audit.C1_LOG))
        verdicts = [b for b in beacons if b.tag == "VERDICT" and b.rest.isdigit()]
        self.assertGreaterEqual(len(verdicts), 6)
        first = verdicts[0]
        self.assertRegex(first.time, r"^\d\d:\d\d:\d\d$")
        self.assertGreater(first.line, 0)

    def test_user_agents_reads_firmware(self):
        self.assertEqual(audit.user_agents(audit.C1_LOG), {"14.00"})


class VerdictTests(unittest.TestCase):
    """Each claim keeps the verdict it is pinned to in EXPECTED."""

    def setUp(self):
        self.results = {r.id: r for r in audit.run()}

    def test_every_claim_runs_without_drift(self):
        for claim_id, result in sorted(self.results.items()):
            with self.subTest(claim=claim_id):
                self.assertTrue(result.ok, f"{claim_id}: {result.detail}")
                self.assertEqual(result.verdict, audit.EXPECTED[claim_id])

    def test_expected_table_matches_claims(self):
        self.assertEqual(set(self.results), set(audit.EXPECTED))

    def test_claim1_window_is_overstated(self):
        r = self.results["1"]
        self.assertEqual(r.verdict, "PARTIAL")
        self.assertEqual(len(r.evidence), 6)

    def test_claimC_names_only_getpid_backed(self):
        self.assertEqual(self.results["C"].verdict, "REFUTED")

    def test_claimF_reclaim_markers_absent(self):
        self.assertEqual(self.results["F"].verdict, "REFUTED")
        self.assertEqual(self.results["F"].evidence, [])

    def test_claimG_foothold_confirmed_rate_overstated(self):
        self.assertEqual(self.results["G"].verdict, "PARTIAL")
        self.assertTrue(self.results["G"].evidence)


class CheckModeTests(unittest.TestCase):
    def test_check_exits_zero_when_pinned(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(audit.main(["--check"]), 0)

    def test_json_mode_runs(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(audit.main(["--json"]), 0)


class OffsetsCrossCheckTests(unittest.TestCase):
    def test_offsets_parse_for_every_firmware(self):
        table = audit.load_offsets()
        self.assertEqual(set(table), {"13.60", "14.00", "14.10"})
        for fw, offsets in table.items():
            with self.subTest(firmware=fw):
                for name in audit.GATE_FIELDS.values():
                    self.assertIn(name, offsets)

    def test_live_gates_reproduce_shipped_offsets(self):
        result = audit.claimO()
        self.assertEqual(result.verdict, "CONFIRMED", result.detail)
        self.assertIn(" 0 mismatches", result.detail)


class LiteralScanTests(unittest.TestCase):
    def test_absent_literal_returns_empty(self):
        hits = audit._count_literal("this-string-is-in-no-capture-xyzzy",
                                    (audit.CONSOLE_LOGS,))
        self.assertEqual(hits, [])

    def test_present_literal_returns_path_and_line(self):
        hits = audit._count_literal("VERDICT 91", (audit.CONSOLE_LOGS,))
        self.assertTrue(hits)
        self.assertRegex(hits[0], r"^details/console-logs/.+:\d+$")


if __name__ == "__main__":
    unittest.main()
