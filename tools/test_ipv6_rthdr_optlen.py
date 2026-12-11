#!/usr/bin/env python3
"""Check every IPV6_RTHDR setsockopt in exploit/native/kernel.js against the
length rule the kernel enforces.

The committed decomp ``details/kernel-decomp/decomp/ip6_setpktopt.c`` (case
0x33) rejects the option unless ``optlen == ip6r_len * 8 + 8`` with an even,
non-zero ``ip6r_len``, type byte 0, and segments byte ``ip6r_len / 2``. Two
spray/setup sites passed an optlen 8 bytes larger than their header declared
(0x80 for len 14, 0x100 for len 30), so the kernel returned EINVAL and the
RTHDR was never set. Fixed 2026-12-11 to 0x78 / 0xF8 (same malloc class).

This pairs each ``setsockopt(..., IPV6_RTHDR, <buf>, <optlen>)`` with the
nearest preceding ``write8(<buf> + 1, <ip6r_len>)`` and checks the rule.
Offline and read-only.
"""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
KERNEL = ROOT / "exploit" / "native" / "kernel.js"
DECOMP = ROOT / "details" / "kernel-decomp" / "decomp" / "ip6_setpktopt.c"

SETSOCKOPT = re.compile(
    r"setsockopt,\s*\[[^\]]*?IPV6_RTHDR,\s*(\w+),\s*(0x[0-9a-fA-F]+|\d+)\]")
LEN_BYTE = re.compile(r"write8\((\w+)\s*\+\s*1,\s*(0x[0-9a-fA-F]+|\d+)\)")


def rthdr_sites():
    """(line, buffer, optlen, ip6r_len) for each IPV6_RTHDR setsockopt."""
    text = KERNEL.read_text(encoding="utf-8")
    sites = []
    for m in SETSOCKOPT.finditer(text):
        buf, optlen = m.group(1), int(m.group(2), 0)
        line = text.count("\n", 0, m.start()) + 1
        # nearest preceding write8(buf + 1, ...) for this buffer
        length = None
        for lm in LEN_BYTE.finditer(text, 0, m.start()):
            if lm.group(1) == buf:
                length = int(lm.group(2), 0)
        sites.append((line, buf, optlen, length))
    return sites


class RthdrOptlen(unittest.TestCase):
    def test_decomp_states_the_rule(self):
        # Guard the premise: the decomp still checks optlen == len*8 + 8.
        self.assertRegex(DECOMP.read_text(encoding="utf-8"), r"\(uint\)\w+ \* 8 \+ 8")

    def test_sites_found(self):
        sites = rthdr_sites()
        self.assertGreaterEqual(len(sites), 6, "expected to find the RTHDR setsockopt sites")
        for line, buf, optlen, length in sites:
            with self.subTest(line=line):
                self.assertIsNotNone(length, f"no ip6r_len byte paired with {buf} at line {line}")

    def test_optlen_matches_header_length(self):
        for line, buf, optlen, length in rthdr_sites():
            with self.subTest(line=line, buf=buf):
                self.assertEqual(optlen, length * 8 + 8,
                                 f"line {line}: optlen 0x{optlen:x} != (ip6r_len {length} + 1)*8")
                self.assertEqual(length % 2, 0, f"line {line}: ip6r_len {length} must be even")
                self.assertNotEqual(length, 0, f"line {line}: ip6r_len must be non-zero")

    def test_known_good_values(self):
        by_line = {line: (optlen, length) for line, _, optlen, length in rthdr_sites()}
        # The two sites fixed on 2026-12-11 land on these values.
        self.assertIn((0x78, 14), by_line.values())
        self.assertIn((0xF8, 30), by_line.values())
        self.assertIn((0x58, 10), by_line.values())


if __name__ == "__main__":
    unittest.main()
