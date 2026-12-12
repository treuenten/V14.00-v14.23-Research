#!/usr/bin/env python3
"""Tests for tools/afroute_firing_recipe_crosscheck.py.

They pin the AF_ROUTE RTA_AUTHOR KASLR *firing recipe* -- the request layout,
the over-read geometry, and the slide arithmetic -- so the finding stays
offline-verifiable and a future edit cannot silently drift a field offset, a
canonical leaked qword, or a SHA-256. The expected values here are written out
independently of the tool's own constants, so a bug in the tool is caught by the
test rather than confirmed by it. Documentation/arithmetic consistency only --
proves nothing about hardware; whether the over-read fires needs a console.
Offline.
"""

import hashlib
import struct
import unittest
from pathlib import Path

from tools import afroute_firing_recipe_crosscheck as afr

REPORT = afr.ROOT / "findings" / "AFROUTE_FIRING_RECIPE_SPEC_2026-12-12.md"

# Values restated independently (sources: findings/ISSUE_357_1400_RTM_GET_VERDICT_
# 2026-12-11.md and tools/tests/verify_1400_api.js).
BOOT_A_170 = 0xFFFFFFFF9012C310
BUILD_1410_110 = 0xFFFFFFFFD3643DB7
BOOT_A_110 = 0xFFFFFFFF8CFB3DB7


class AllChecksPass(unittest.TestCase):
    def test_every_check_passes(self):
        res = afr.checks()
        failed = [(tag, detail) for tag, ok, detail in res if not ok]
        self.assertEqual(failed, [], f"failing checks: {failed}")
        self.assertGreaterEqual(len(res), 26)

    def test_check_cli_returns_zero(self):
        self.assertEqual(afr.main(["--check"]), 0)

    def test_report_cli_returns_zero(self):
        self.assertEqual(afr.main(["--report"]), 0)


class RequestLayout(unittest.TestCase):
    """Reconstructed request matches the byte-verified field map, independently."""

    def setUp(self):
        self.req = afr.build_request()

    def test_length_and_header(self):
        self.assertEqual(len(self.req), 0x1F0)
        self.assertEqual(struct.unpack_from("<H", self.req, 0)[0], 0x1F0)
        self.assertEqual(self.req[2], 5)           # rtm_version
        self.assertEqual(self.req[3], 4)           # rtm_type RTM_GET
        self.assertEqual(struct.unpack_from("<I", self.req, 12)[0], 0x41)  # DST|AUTHOR
        self.assertEqual(struct.unpack_from("<I", self.req, 20)[0], 0x1234)

    def test_oversized_dst_at_0x98(self):
        self.assertEqual(self.req[0x98], 0x58)     # the field the non-firing request lacks
        self.assertEqual(self.req[0x99], 2)        # AF_INET
        self.assertEqual(struct.unpack_from("<I", self.req, 0x9C)[0], 0x0100007F)  # 127.0.0.1

    def test_author_at_0xf0(self):
        self.assertEqual(self.req[0xF0], 0xFF)     # oversized sa_len
        self.assertEqual(self.req[0xF1], 28)       # AF_INET6

    def test_fourteen_markers(self):
        for k in range(14):
            self.assertEqual(struct.unpack_from("<Q", self.req, 0xF8 + 8 * k)[0], 0x0000DEAD00000000 + k)
        self.assertEqual(0xF8 + 8 * 14, 0x168)     # markers end, last byte 0x167
        self.assertLess(0xF0 + 0xFF, 0x1F0)        # AUTHOR extent 0x1ef fits


class OverReadGeometry(unittest.TestCase):
    def test_reply_addr_algebra(self):
        # reply 0x47 == request 0x41 plus GATEWAY|NETMASK the kernel rebuilt
        self.assertEqual(0x47, 0x41 | 0x02 | 0x04)
        self.assertEqual(afr.REP_ADDRS, 0x47)

    def test_echo_boundary_two_honest_counts(self):
        # byte-granular: echo 28 bytes from +0xc8 -> kernel data first byte +0xe4
        self.assertEqual(0xC8 + 28, 0xE4)
        # qword-aligned: the +0xe0 qword straddles that byte boundary (mixed)
        self.assertLess(0xE0, 0xE4)
        self.assertLess(0xE4, 0xE0 + 8)

    def test_sites_in_kernel_region(self):
        for s in (0x110, 0x138, 0x170, 0x180):
            self.assertTrue(0xE4 <= s < 0x1C8 and s % 8 == 0)


class SlideArithmetic(unittest.TestCase):
    def test_boot_a_implied_rva(self):
        # +0x170 implied RVA against MotoSquid's 0x...80000000 base + boot-A slide
        self.assertEqual(BOOT_A_170 - (0xFFFFFFFF80000000 + 0xC5D0000), 0x3B5C310)

    def test_intersite_delta_slide_independent(self):
        self.assertEqual(afr.BOOT_A[0x138] - afr.BOOT_A[0x110], 0x1D99B59)

    def test_uniform_cross_build_delta(self):
        self.assertEqual(BUILD_1410_110 - BOOT_A_110, 0x46690000)

    def test_low16_invariants(self):
        self.assertEqual(BOOT_A_110 & 0xFFFF, 0x3DB7)
        self.assertEqual(BUILD_1410_110 & 0xFFFF, 0x3DB7)

    def test_all_slides_aligned(self):
        for sl in afr.BOOT_SLIDES.values():
            self.assertEqual(sl % 0x10000, 0)


class Provenance(unittest.TestCase):
    def test_sha_strings_are_64_hex(self):
        for h in (afr.SHA_REQUEST, afr.SHA_REPLY_A):
            self.assertEqual(len(h), 64)
            int(h, 16)  # raises if not hex

    def test_grade_is_honest(self):
        # The recipe is byte-verified for boot A only; the rest is reporter-asserted.
        self.assertIn("grade S", afr.GRADE)
        self.assertIn("[R]", afr.GRADE)
        self.assertIn("not kernel R/W", afr.GRADE)
        self.assertIn("not an absolute base", afr.GRADE)

    def test_evidence_files_carry_the_literals(self):
        # Silent-edit guard, matched to where each literal actually lives: the
        # byte-verdict doc carries the canonical qwords (and only truncated
        # SHAs); the full 64-hex SHA-256s live in the live checker.
        verdict = (afr.ROOT / "findings" / "ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md").read_text(
            encoding="utf-8", errors="replace"
        ).lower()
        self.assertIn("8cfb3db7", verdict)
        self.assertIn("9012c310", verdict)
        checker = (afr.ROOT / "tools" / "tests" / "verify_1400_api.js").read_text(
            encoding="utf-8", errors="replace"
        ).lower()
        self.assertIn(afr.SHA_REQUEST, checker)
        self.assertIn(afr.SHA_REPLY_A, checker)


class ReportSync(unittest.TestCase):
    def test_report_exists_and_embeds_summary(self):
        self.assertTrue(REPORT.is_file(), f"missing {REPORT}")
        self.assertIn(afr.summary(), REPORT.read_text(encoding="utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()
