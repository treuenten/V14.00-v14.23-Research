#!/usr/bin/env python3
"""Pin the native exploit modules' hardcoded ABI constants to committed ground truth.

The 2026-12-11 static audit found two ABI-constant defects that no test covered:
`SO_RCVTIMEO` defined as `0x20` (= `SO_BROADCAST`) instead of `0x1006`, and a
`rtm_version`/`rtm_type` byte swap in `krecon.js`. `test_exploit_syscall_numbers.py`
only pins tables whose name contains `SYS`, so socket-option / protocol / IPv6-option
constants slipped through.

This test cross-checks every socket/protocol/IPv6 ABI constant hardcoded in the
native and webkit exploit modules against the canonical values recorded in
`findings/ALL_PROBES.md` (several also confirmed by the committed 14.22 decomp).
Each canonical value is corroborated live against `ALL_PROBES.md` so the pinned
map cannot drift from committed ground truth. A native constant that disagrees
with the canonical value fails the test unless it is on the documented,
console-dependent KNOWN_DIVERGENCES allowlist (see
`findings/EXPLOIT_CODE_REVIEW_2026-12-11.md`).
"""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ALL_PROBES = os.path.join(ROOT, "findings", "ALL_PROBES.md")

# Canonical ABI constant values, each grounded in findings/ALL_PROBES.md
# (line hints are indicative; the corroboration test re-checks the whole file).
# IPV6_* options are additionally confirmed by details/kernel-decomp/decomp/
# ip6_setpktopt.c (cases 0x2e/0x30/0x33/0x3d).
AUTHORITATIVE = {
    "SOL_SOCKET": 0xFFFF,          # ALL_PROBES.md:14005
    "SO_LINGER": 0x0080,          # :8896, :17797
    "SO_RCVTIMEO": 0x1006,        # :15792, :17801
    "SO_BROADCAST": 0x0020,       # :8895, :17796 (what 0x20 actually is)
    "AF_ROUTE": 17,               # :17591
    "AF_INET6": 28,               # :9339
    "AF_INET": 2,                 # :9338
    "SOCK_RAW": 3,                # :9337
    "SOCK_STREAM": 1,             # :14004
    "MSG_DONTWAIT": 0x80,         # :15148
    "MSG_PEEK": 0x02,             # :15150
    "RTM_GET": 4,                 # :9342
    "RTA_DST": 0x01,              # :620038
    "RTA_AUTHOR": 0x40,           # :620010
    "SCM_RIGHTS": 1,              # :16736
    "IPV6_PKTINFO": 46,           # :329039 (decomp case 0x2e)
    "IPV6_NEXTHOP": 48,           # :499375 (decomp case 0x30)
    "IPV6_RTHDR": 51,             # :262599 (decomp case 0x33)
    "IPV6_TCLASS": 61,            # :338828 (decomp case 0x3d)
    "IPV6_2292PKTOPTIONS": 25,    # :587649
}

# Names used in the native modules that are deliberately NOT pinned here:
#   SO_USELOOPBACK, RTA_GENMASK, RTA_IFP  -> no canonical entry in ALL_PROBES.md
#   DMEM_SIZE, DMEM_QUERY                 -> native values are ioctl command codes;
#       ALL_PROBES.md's same-named entries are memory sizes (name collision)
#   MSG_LEN, MSG_SIZE                     -> local buffer sizes, not ABI constants
# These are excluded rather than guessed; add them only with committed ground truth.

# Documented, console-dependent divergences that are intentionally NOT fixed
# (findings/EXPLOIT_CODE_REVIEW_2026-12-11.md, finding D7). Tolerated at the
# recorded value OR the canonical value (so a later console-validated fix passes).
KNOWN_DIVERGENCES = {
    ("exploit/native/kernel.js", "SO_RCVTIMEO"): 0x20,
    ("exploit/native/krecon.js", "SO_RCVTIMEO"): 0x20,
}

MODULES = [
    "exploit/core.js",  # definition site of AF_INET/AF_INET6/SOCK_STREAM/SOL_SOCKET
    "exploit/native/kernel.js",
    "exploit/native/krecon.js",
    "exploit/native/kprobe.js",
    "exploit/native/boot.js",
    "exploit/native/call.js",
    "exploit/native/rop.js",
    "exploit/native/arena.js",
    "exploit/webkit/arw.js",
]

# `NAME = 0xHEX` or `NAME = DECIMAL` (hex alternative first so 0x33 is not read as 0).
_ASSIGN = re.compile(
    r"\b(%s)\s*=\s*(0x[0-9A-Fa-f]+|\d+)\b"
    % "|".join(re.escape(n) for n in AUTHORITATIVE)
)


def _as_int(tok):
    return int(tok, 16) if tok.lower().startswith("0x") else int(tok)


class AbiConstantsTest(unittest.TestCase):
    def test_canonical_values_corroborated_in_all_probes(self):
        # Every canonical value must appear in ALL_PROBES.md in some assignment /
        # table form, so the pinned map stays grounded in committed ground truth.
        # Two single-pass scans collect (name -> {values present}); assert each
        # canonical pair is among them.
        self.assertTrue(os.path.exists(ALL_PROBES), "ALL_PROBES.md missing")
        with open(ALL_PROBES, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        names = "|".join(re.escape(n) for n in AUTHORITATIVE)
        num = r"(0x[0-9A-Fa-f]+|\d+)"
        assign = re.compile(r"\b(%s)\b\s*[=(]\s*%s" % (names, num))
        table = re.compile(r"\{\s*%s\s*,\s*\"(%s)\"" % (num, names))
        present = {n: set() for n in AUTHORITATIVE}
        for m in assign.finditer(text):
            present[m.group(1)].add(_as_int(m.group(2)))
        for m in table.finditer(text):
            present[m.group(2)].add(_as_int(m.group(1)))
        for name, value in AUTHORITATIVE.items():
            self.assertIn(
                value,
                present[name],
                "canonical %s=%#x (%d) not corroborated in ALL_PROBES.md"
                % (name, value, value),
            )

    def test_native_constants_match_authoritative(self):
        failures = []
        for rel in MODULES:
            path = os.path.join(ROOT, rel)
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            for m in _ASSIGN.finditer(src):
                name, tok = m.group(1), m.group(2)
                val = _as_int(tok)
                expected = AUTHORITATIVE[name]
                if val == expected:
                    continue
                allowed = KNOWN_DIVERGENCES.get((rel, name))
                if allowed is not None and val == allowed:
                    continue  # documented, console-dependent divergence
                failures.append(
                    "%s: %s = %#x, expected %#x%s"
                    % (
                        rel,
                        name,
                        val,
                        expected,
                        "" if allowed is None else " (or documented %#x)" % allowed,
                    )
                )
        self.assertEqual(
            failures,
            [],
            "ABI constant(s) disagree with committed ground truth:\n  "
            + "\n  ".join(failures),
        )

    def test_known_divergences_still_present(self):
        # Keep the allowlist honest: each listed divergence must still exist in
        # the module at its recorded value (else remove it from the allowlist and
        # from the review doc). If it was fixed to the canonical value, update both.
        for (rel, name), val in KNOWN_DIVERGENCES.items():
            path = os.path.join(ROOT, rel)
            self.assertTrue(os.path.exists(path), "%s missing" % rel)
            with open(path, encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            seen = {
                _as_int(m.group(2))
                for m in _ASSIGN.finditer(src)
                if m.group(1) == name
            }
            self.assertTrue(
                val in seen or AUTHORITATIVE[name] in seen,
                "allowlisted divergence %s in %s no longer present (neither "
                "%#x nor canonical %#x found); update the allowlist and the "
                "review doc" % (name, rel, val, AUTHORITATIVE[name]),
            )


if __name__ == "__main__":
    unittest.main()
