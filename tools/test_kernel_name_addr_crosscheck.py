#!/usr/bin/env python3
"""Tests for tools/kernel_name_addr_crosscheck.py.

They pin the symbolic-name -> address consistency between the kernel analysis
docs and the committed 14.22 symbol table: if a doc starts asserting a symbol at
an address the curated table does not give for it, or representative pinned
citations drift, a test fails. This is documentation consistency only -- it
proves nothing about hardware. Offline.
"""

from pathlib import Path
import unittest

from tools import kernel_name_addr_crosscheck as kx

REPORT = kx.ROOT / "findings" / "KERNEL_NAME_ADDR_CROSSCHECK_2026-12-11.md"

# Representative citations that must stay present and correct. Each is a real
# `name = addr` / `name @ addr` assertion verified by hand against the curated
# table; if one is corrupted, deleted, or the table moves the symbol, the pin
# fails and forces a re-review rather than a silent pass.
PINNED = {
    "route_output": "0xffffffff80d0a0b0",
    "rtsock_routemsg": "0xffffffff80d08920",
    "lltable_sysctl_dumparp": "0xffffffff8090f5d0",
    "ipmi_acquire_kid": "0xffffffff80817270",
    "ipmi_release_kid": "0xffffffff80817330",
    "ipmi_create_kid": "0xffffffff80816c00",
    "ipmi_destroy_kid": "0xffffffff80816fa0",
    "ipmi_free_kid": "0xffffffff80816b80",
}


class TableTests(unittest.TestCase):
    def test_table_loads(self):
        name_to_addrs, _ = kx.load_table()
        self.assertGreater(len(name_to_addrs), 8000)

    def test_pinned_symbols_resolve_in_table(self):
        name_to_addrs, _ = kx.load_table()
        for name, addr in PINNED.items():
            with self.subTest(symbol=name):
                self.assertIn(name, name_to_addrs)
                self.assertIn(addr, name_to_addrs[name])


class ScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.name_to_addrs, cls.checked, cls.disagreements = kx.scan()

    def test_meaningful_coverage(self):
        # Guards against the check silently becoming vacuous if the patterns,
        # docs, or table change so nothing matches anymore.
        self.assertGreaterEqual(len(self.checked), 25)

    def test_no_disagreements(self):
        self.assertEqual(
            self.disagreements,
            [],
            [f"{d[0]}:{d[1]} {d[2]} @ {d[3]} (table {d[2]}={d[4]})" for d in self.disagreements],
        )

    def test_pinned_citations_present_and_correct(self):
        cited = {(name, addr) for _, _, name, addr in self.checked}
        for name, addr in PINNED.items():
            with self.subTest(symbol=name):
                self.assertIn((name, addr), cited)

    def test_check_entry_point_passes(self):
        self.assertEqual(kx.main(["--check"]), 0)


class ReportTests(unittest.TestCase):
    def test_report_exists_and_matches_current_summary(self):
        self.assertTrue(REPORT.is_file(), f"missing report: {REPORT}")
        self.assertIn(kx.summary(), REPORT.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
