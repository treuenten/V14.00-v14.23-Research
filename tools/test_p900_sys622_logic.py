#!/usr/bin/env python3
"""Regression test for the sys622 reachability probe and its offline dry-run.

probes/phase13_webkit/p900_sys622_reachability.js issues ONE read-only syscall
622 (ipmimgr_call) in a shape the upstream notes mark as the only non-lethal
one from WebContent: cmd 0x100, size 0x40 in ARG5, a stage-allocated buffer in
arg3, never six zeros and never a cmd in the lethal 0x400..0x493 range.

tools/tests/test_p900_sys622_logic.js runs that real payload round-by-round
against a kernel model (dispatched / enosys / lethal) plus a SAFETY model that
throws if the payload ever drifts into the lethal shape. This module runs that
dry-run under Node when Node is installed, and otherwise checks the probe's
source shape so the safety invariants are still pinned offline.

Ported from upstream ZigZagBoi1 (probe + dry-run), with the dry-run's source
resolution adapted to this fork's exploit/ layout. Offline.
"""

from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent
PROBE = ROOT / "probes" / "phase13_webkit" / "p900_sys622_reachability.js"
DRYRUN = ROOT / "tools" / "tests" / "test_p900_sys622_logic.js"


class Sys622ProbeShape(unittest.TestCase):
    def setUp(self):
        self.src = PROBE.read_text(encoding="utf-8")

    def test_probe_exists_and_exports_poc_hooks(self):
        self.assertIn("var poc_run = ipmi622_run;", self.src)
        self.assertIn("var poc_done = ipmi622_done;", self.src)

    def test_only_the_safe_shape_is_issued(self):
        # cmd 0x100, size 0x40 as literals, exactly syscall 622.
        self.assertIn("SYS: 622", self.src)
        self.assertIn("CMD: 0x100", self.src)
        self.assertIn("SIZE: 0x40", self.src)
        # The call passes [CMD, 0, buf, 0, SIZE, 0] -- size in ARG5, extra 0.
        self.assertIn("args: [K.CMD, 0, K.buf, 0, K.SIZE, 0]", self.src)

    def test_no_lethal_command_range(self):
        # No cmd in the 0x400..0x493 table-4 range the notes call lethal.
        for bad in ("0x400", "0x420", "0x493"):
            self.assertNotIn("CMD: " + bad, self.src)


class Sys622DryRun(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_dryrun_passes_under_node(self):
        out = subprocess.run(
            ["node", str(DRYRUN)], capture_output=True, text=True
        )
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertRegex(out.stdout, r"\b0 failed\b")


if __name__ == "__main__":
    unittest.main()
