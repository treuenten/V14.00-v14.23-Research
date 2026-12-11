#!/usr/bin/env python3
"""Regression tests for the run-17 static fixes in exploit/native/kernel.js
(and one telemetry fix in exploit/webkit/arw.js).

Run 17 (2026-12-11) adversarial static audit of the exploit payload found four
NEW clear static bugs, all on code paths that cannot currently execute on retail
14.00 (the jailbreak/pipe-R/W bootstrap runs only after kernel R/W is
established, which is unsolved on 14.00). Each fix is either behaviour-preserving
or restores obvious intent against committed ground truth; this module pins all
four so they cannot silently regress. It does NOT assert the exploit works — only
that these specific transcription/precision/layout errors stay fixed.

Covered:

1. thr_param.rtp offset. In kernel_create_thread the FreeBSD `struct thr_param`
   `rtp` (struct rtprio *) sits at +0x48 (72), after the 4-byte pad that follows
   the int `flags` at +0x40. The code wrote it at +0x44 (68) — an off-by-4.
   Behaviour-preserving (malloc zero-fills and the written value is 0), but the
   misaligned write left rtp's high dword uninitialised if the buffer were ever
   not pre-zeroed.

2. Number()-vs-BigInt kernel-address truncation. kread/kwrite accept BigInt and
   do BigInt offset arithmetic internally; several call sites in
   kernel_pipe_upgrade / kernel_find_proc / kernel_jailbreak wrapped the 64-bit
   kernel pointer in Number() before adding the field offset. A PS5 kernel
   pointer (>= 0xFFFFF800_00000000, and the text base 0xffffffff80210000) exceeds
   2**53, so Number() rounds away the low ~11 bits AND the offset. This test pins
   that no k-read/k-write call wraps its address in Number().

3. KERN_OFFSETS['14.22'] base-relative globals. rootvnode / pidhashtbl /
   pidhash_mask / allproc were each 0x2000000 too low (a bad hex subtraction
   inherited from findings/kernel/kaslr_defeat_strategy.md). The committed
   absolute addresses (findings/kernel/verified_offsets_14.22.md, "confirmed")
   minus the unslid text base give the correct offsets; prison0 was already
   correct and is used here as a control.

4. arw.js SETUP beacon getterPairs. The SETUP telemetry beacon hardcoded a stale
   getterPairs=1700 while the getter loop and the BOOT beacon use
   STREAM_PAIR_COUNT (=800). Non-behavioural (navigator.sendBeacon string only);
   fixed so the two emitted counts agree.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNEL_JS = os.path.join(ROOT, "exploit", "native", "kernel.js")
ARW_JS = os.path.join(ROOT, "exploit", "webkit", "arw.js")

# Committed absolute 14.22 kernel globals (findings/kernel/verified_offsets_14.22.md,
# graded "confirmed"; cross-checked in kernel_14.22_analysis.md and
# jailbreak_endgame.md). These are the ground truth; the base-relative offsets in
# KERN_OFFSETS are derived from them, so this test recomputes rather than
# hardcoding the relative values alongside the code.
ABS_14_22 = {
    "prison0": 0xFFFFFFFF82E36FE0,
    "rootvnode": 0xFFFFFFFF8404B510,
    "pidhashtbl": 0xFFFFFFFF837C9E38,
    "pidhash_mask": 0xFFFFFFFF837C9E30,
    "allproc": 0xFFFFFFFF837C9EA0,
}
# Unslid kernel text (link) base — also the base KERN_OFFSETS entries are relative
# to. 0xffffffff80210000 on 14.22.
TEXT_LINK_BASE = 0xFFFFFFFF80210000


def _kernel_src():
    return open(KERNEL_JS, encoding="utf-8").read()


def _slice_function(src, signature):
    start = src.index(signature)
    depth = 0
    i = src.index("{", start)
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[start : j + 1]
    raise AssertionError("could not delimit %r" % signature)


class ThrParamRtpOffsetTest(unittest.TestCase):
    def setUp(self):
        self.fn = _slice_function(
            _kernel_src(), "function kernel_create_thread("
        )

    def test_flags_and_rtp_offsets(self):
        # flags is an int at +0x40 (write32), rtp is a pointer at +0x48 (write64).
        self.assertRegex(
            self.fn,
            r"write32\(thr_param \+ 64, 0\);",
            "thr_param flags must be write32 at +0x40 (64)",
        )
        self.assertRegex(
            self.fn,
            r"write64\(thr_param \+ 72, 0\);",
            "thr_param rtp must be write64 at +0x48 (72), not +0x44 (68)",
        )
        # The off-by-4 value must not reappear as the rtp write.
        self.assertNotRegex(
            self.fn,
            r"write64\(thr_param \+ 68,",
            "thr_param rtp off-by-4 (+0x44) regressed",
        )

    def test_struct_fits_allocation(self):
        m = re.search(r"const thr_param = malloc\((0x[0-9A-Fa-f]+)\);", self.fn)
        self.assertIsNotNone(m, "thr_param malloc not found")
        size = int(m.group(1), 16)
        self.assertGreaterEqual(size, 72 + 8, "thr_param alloc too small for rtp@+0x48")

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_node_rtp_offset_aligned(self):
        harness = (
            "const buf=new Uint8Array(0x68); const dv=new DataView(buf.buffer);\n"
            "// Replay the aligned pointer-field writes; rtp must be 8-aligned at 0x48.\n"
            "const flagsOff=64, rtpOff=72;\n"
            "if (rtpOff % 8 !== 0) { console.log('rtp not 8-aligned'); process.exit(2); }\n"
            "if (rtpOff !== flagsOff + 8) { console.log('rtp not one qword after flags qword'); process.exit(3); }\n"
            "if (rtpOff + 8 > buf.length) { console.log('rtp past alloc'); process.exit(4); }\n"
            "dv.setUint32(flagsOff,0,true); dv.setBigUint64(rtpOff,0n,true);\n"
            "console.log('OK');\n"
        )
        self._run_node(harness)

    def _run_node(self, harness):
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
            fh.write(harness)
            path = fh.name
        try:
            res = subprocess.run(
                ["node", path], capture_output=True, text=True, timeout=30
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("OK", res.stdout)
        finally:
            os.unlink(path)


class KernelAddressBigIntTest(unittest.TestCase):
    def test_no_number_wrapped_kaddr(self):
        src = _kernel_src()
        offenders = re.findall(
            r"k(?:read|write)(?:32|64)\(Number\(", src
        )
        self.assertEqual(
            offenders,
            [],
            "kernel-address arithmetic must stay BigInt: a k-read/k-write wraps "
            "its address in Number() (truncates PS5 kernel pointers > 2**53)",
        )

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_node_number_truncates_kaddr(self):
        # Prove the bug and the fix: Number() rounds a real PS5 kernel pointer,
        # BigInt + offset preserves it.
        harness = (
            "const p=0xfffff8000e123200n;\n"
            "const bad=BigInt(Number(p)+0x48);\n"   # old (truncating) form
            "const good=p+0x48n;\n"                 # new (BigInt) form
            "if (bad === good) { console.log('expected truncation did not occur'); process.exit(2); }\n"
            "if ((good & 0xfffn) !== 0x248n) { console.log('offset lost in BigInt path'); process.exit(3); }\n"
            "if (BigInt(Number(p)) === p) { console.log('Number round-trip unexpectedly lossless'); process.exit(4); }\n"
            "console.log('OK bad='+bad.toString(16)+' good='+good.toString(16));\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
            fh.write(harness)
            path = fh.name
        try:
            res = subprocess.run(
                ["node", path], capture_output=True, text=True, timeout=30
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("OK", res.stdout)
        finally:
            os.unlink(path)


class KernOffsets1422Test(unittest.TestCase):
    def setUp(self):
        self.src = _kernel_src()
        self.block = _slice_function(self.src, "const KERN_OFFSETS = {")

    def _expected(self, name):
        return ABS_14_22[name] - TEXT_LINK_BASE

    def test_table_offsets_match_committed_absolutes(self):
        for name in ABS_14_22:
            m = re.search(
                r"\b%s:\s*(0x[0-9A-Fa-f]+)" % re.escape(name), self.block
            )
            self.assertIsNotNone(m, "%s missing from KERN_OFFSETS['14.22']" % name)
            got = int(m.group(1), 16)
            self.assertEqual(
                got,
                self._expected(name),
                "KERN_OFFSETS['14.22'].%s = %#x but committed absolute %#x - "
                "text base %#x = %#x"
                % (name, got, ABS_14_22[name], TEXT_LINK_BASE, self._expected(name)),
            )

    def test_inline_fallback_literals_match(self):
        # kernel_find_proc / kernel_jailbreak carry `|| 0x...` fallbacks that must
        # equal the corrected offsets.
        for name in ("pidhashtbl", "rootvnode"):
            m = re.search(
                r"offsets\.%s \|\| (0x[0-9A-Fa-f]+)" % name, self.src
            )
            self.assertIsNotNone(m, "%s fallback literal not found" % name)
            self.assertEqual(
                int(m.group(1), 16),
                self._expected(name),
                "%s inline fallback drifted from the corrected offset" % name,
            )

    def test_old_low_values_gone_from_code(self):
        # The 0x2000000-low values must not be asserted as live offsets.
        for stale in ("0x1E3B510", "0x15B9E38", "0x15B9E30", "0x15B9EA0"):
            self.assertNotRegex(
                self.src,
                r":\s*%s\b" % stale,
                "stale low offset %s still present as a table value" % stale,
            )
            self.assertNotRegex(
                self.src,
                r"\|\| %s\b" % stale,
                "stale low offset %s still present as a fallback" % stale,
            )


class ArwSetupBeaconPairsTest(unittest.TestCase):
    def setUp(self):
        self.src = open(ARW_JS, encoding="utf-8").read()

    def test_stream_pair_count_is_800(self):
        m = re.search(r"const STREAM_PAIR_COUNT = (\d+);", self.src)
        self.assertIsNotNone(m, "STREAM_PAIR_COUNT not found")
        self.assertEqual(int(m.group(1)), 800)

    def test_setup_beacon_tracks_stream_pair_count(self):
        self.assertNotIn(
            "getterPairs=1700",
            self.src,
            "stale getterPairs=1700 literal regressed in the SETUP beacon",
        )
        self.assertIn(
            "getterPairs=${STREAM_PAIR_COUNT}",
            self.src,
            "SETUP beacon must report getterPairs from STREAM_PAIR_COUNT",
        )


if __name__ == "__main__":
    unittest.main()
