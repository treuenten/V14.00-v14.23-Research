#!/usr/bin/env python3
"""Tests for tools/kernel_symbol_crosscheck.py.

They pin the cross-check between the kernel analysis docs and the committed
14.22 symbol table: if a cited function address stops resolving the way the
report records, or a pinned reference leaves the docs, a test fails. Offline.
"""

from pathlib import Path
import unittest

from tools import kernel_symbol_crosscheck as kx

REPORT = kx.ROOT / "findings" / "KERNEL_SYMBOL_CROSSCHECK_2026-12-11.md"


class TableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table = kx.load_table()

    def test_table_loads_and_names_are_unique(self):
        self.assertGreater(len(self.table.rows), 25000)
        self.assertEqual(len(self.table.by_name), len(self.table.rows))

    def test_exact_interior_unmapped(self):
        first = self.table.rows[0]
        self.assertEqual(self.table.resolve(first.ea).kind, "exact")
        if first.size > 1:
            self.assertEqual(self.table.resolve(first.ea + 1).kind, "interior")
        self.assertEqual(self.table.resolve(0x1).kind, "unmapped")

    def test_sub_token_implies_kernel_prefix(self):
        self.assertEqual(kx.addr_of("sub_80D2F990"), 0xFFFFFFFF80D2F990)
        self.assertEqual(kx.addr_of("func_0xffffffff80811cb0"), 0xFFFFFFFF80811CB0)


class ClaimTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table = kx.load_table()
        cls.claims = kx.check_claims(cls.table)

    def test_every_pinned_reference_still_in_docs(self):
        for result in self.claims:
            with self.subTest(token=result.claim.token):
                self.assertTrue(result.present, f"{result.claim.token} not found in scanned docs")

    def test_every_claim_resolves_as_recorded(self):
        for result in self.claims:
            with self.subTest(token=result.claim.token):
                self.assertTrue(result.ok, f"{result.claim.token}: got {result.got}, expected {result.claim.expect}")

    def test_return_zero_gates_named_as_stubs(self):
        got = {r.claim.token: r.got for r in self.claims}
        self.assertIn("return_zero", got["sub_80D2F990"])
        self.assertIn("return_zero", got["sub_807ADEE0"])

    def test_cap_bit62_check_name_encodes_bit62(self):
        got = {r.claim.token: r.got for r in self.claims}
        self.assertEqual(got["sub_80811680"], "exact:ctx_flag_test_bit62")

    def test_disagreement_is_flagged_in_note(self):
        note = next(c.note for c in kx.CLAIMS if c.token == "func_0xffffffff80991c10")
        self.assertIn("DISAGREEMENT", note)

    def test_unresolved_addresses_are_not_function_entries(self):
        for name, addr, still_unmapped, _ in kx.check_unresolved(self.table):
            with self.subTest(name=name):
                self.assertTrue(still_unmapped, f"{name} now resolves to a function entry")


class ScanTests(unittest.TestCase):
    def test_all_cited_function_addresses_are_real_entries(self):
        table = kx.load_table()
        hits = kx.scan(table)
        self.assertGreater(len(hits), 20)
        # Every func_/sub_ reference in the docs must be a real function entry;
        # an interior or unmapped one would mean a stale or wrong address.
        bad = [h for h in hits if h.resolution.kind != "exact"]
        self.assertEqual(bad, [], [f"{h.token} in {h.doc}: {h.resolution.describe()}" for h in bad])


class ReportTests(unittest.TestCase):
    def test_report_has_current_table(self):
        table = kx.load_table()
        claims = kx.check_claims(table)
        self.assertIn(kx.markdown(claims), REPORT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
