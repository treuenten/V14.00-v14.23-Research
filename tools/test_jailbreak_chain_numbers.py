#!/usr/bin/env python3
"""Pin the counts quoted in JAILBREAK_CHAIN_14_10.md to their raw captures.

The gate-1 section of JAILBREAK_CHAIN_14_10.md quotes results of the 2026-10-22
IPv6 multicast-filter probes (50g-50x). Each test reads the committed capture
and checks the number the doc states; all matched when audited on 2026-12-11.
Offline and read-only.
"""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
CAPTURES = ROOT / "details" / "phase11_network_attacks"
DOC = ROOT / "JAILBREAK_CHAIN_14_10.md"


def capture(name: str) -> str:
    return (CAPTURES / name).read_text(encoding="utf-8", errors="replace")


def census(name: str) -> dict[str, int]:
    match = re.search(r"^census (.*)$", capture(name), re.MULTILINE)
    return {k: int(v) for k, v in (p.split("=") for p in match.group(1).split())}


def summary(name: str) -> dict[str, str]:
    match = re.search(r"^summary (.*)$", capture(name), re.MULTILINE)
    return dict(p.split("=", 1) for p in match.group(1).split())


class ChainDocNumbers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = DOC.read_text(encoding="utf-8")

    def test_50f_capture_named_by_doc_exists(self):
        name = "50f_ipv6_msfilter_aligned_20261022_183727.txt"
        self.assertIn(name, self.doc)
        self.assertTrue((CAPTURES / name).is_file())

    def test_50g_128_sources_accepted_256_rejected(self):
        self.assertIn("up to 128 entries (16 KiB) returning `0`; 256 entries", self.doc)
        text = capture("50g_ipv6_msfilter_source_sizes_20261022_184026.txt")
        self.assertRegex(text, r"RESULT nsrcs=128 ok=true rv=0x0\n")
        self.assertRegex(text, r"RESULT nsrcs=256 ok=true rv=0xf+\n")

    def test_50h_first_child_minus_one_then_zero(self):
        first = capture("50h_ipv6_msfilter_child_control_20261022_184128.txt")
        second = capture("50h_ipv6_msfilter_child_control_20261022_184413.txt")
        self.assertIn("child setsockopt return=0xFFFFFFFFFFFFFFFF", first)
        self.assertIn("child setsockopt return=0x0000000000000000", second)

    def test_50i_and_50k_sixteen_successful_pairs(self):
        self.assertIn("Probe 50i ran 16 filter/leave pairs", self.doc)
        for name in ("50i_ipv6_msfilter_leave_overlap_20261022_184502.txt",
                     "50k_ipv6_msfilter_pipe_gated_20261022_184723.txt"):
            with self.subTest(capture=name):
                self.assertEqual(summary(name)["child_success"], "16")
                self.assertEqual(summary(name)["child_rejected"], "0")
                self.assertEqual(summary(name)["leave_failed"], "0")

    def test_50q_and_50t_one_success_in_4096(self):
        self.assertIn("1 success in 4,096", self.doc)
        for name in ("50q_ipv6_msfilter_return_census_20261022_195332.txt",
                     "50t_ipv6_msfilter_child_repeat_control_20261022_195411.txt"):
            with self.subTest(capture=name):
                c = census(name)
                self.assertEqual((c["success"], c["failure"]), (1, 4095))

    def test_50v_sixteen_of_sixteen(self):
        self.assertIn("got 16/16 successes", self.doc)
        c = census("50v_ipv6_msfilter_full_register_restore_20261022_195505.txt")
        self.assertEqual((c["success"], c["failure"]), (16, 0))

    def test_50w_race_counts(self):
        self.assertIn("173 accepted and 1,875 rejected", self.doc)
        self.assertIn("2,048 successful parent leave/rejoin pairs", self.doc)
        name = "50w_ipv6_msfilter_valid_call_race_20261022_195515.txt"
        self.assertEqual((census(name)["success"], census(name)["failure"]), (173, 1875))
        s = summary(name)
        self.assertEqual((s["leaves"], s["rejoins"], s["child_exited"]), ("2048", "2048", "true"))

    def test_50x_no_parent_all_accepted(self):
        self.assertIn("2,048/2,048 accepted", self.doc)
        c = census("50x_ipv6_msfilter_long_no_parent_20261022_195650.txt")
        self.assertEqual((c["success"], c["failure"]), (2048, 0))


if __name__ == "__main__":
    unittest.main()
