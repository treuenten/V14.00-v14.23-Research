#!/usr/bin/env python3
"""Tests for tools/ipmi_sys622_abi_crosscheck.py.

They pin the syscall-622 (ipmimgr_call) ABI the cross-checker verifies -- the
six argument slots (arg2 = 4-byte status output, arg3 = command block, arg4 =
length <= 0x40) and the syscallCreateClient command block (+0x08 name pointer
<= 0x19, +0x10 config pointer 0x150, NULL => EINVAL before any client is
allocated) -- so the committed decompilation/capture evidence cannot drift and
the known exploit/native/kernel.js mismatch stays on record. A Node-backed case
builds the documented corrected command block in a mocked arena and asserts its
byte layout independently, so the spec's corrected shape is self-consistent.

Documentation/ABI consistency only -- proves nothing about hardware. Whether the
corrected create call reaches syscallCreateClient, and which command number
selects it, needs a console (see the spec's open item). Offline.
"""

import json
import shutil
import subprocess
import unittest
from pathlib import Path

from tools import ipmi_sys622_abi_crosscheck as abi

SPEC = abi.ROOT / "findings" / "kernel" / "IPMI_SYS622_ABI_SPEC_2026-12-12.md"


class AnchorsPresent(unittest.TestCase):
    """Every committed ABI anchor is present (no evidence drift)."""

    def test_all_anchors_present(self):
        results, ok = abi.check_anchors()
        missing = [(label, desc) for label, desc, present in results if not present]
        self.assertEqual(missing, [], "missing anchors: %r" % missing)
        self.assertTrue(ok)

    def test_anchor_count_covers_every_source(self):
        results, _ = abi.check_anchors()
        labels = {label for label, _, _ in results}
        self.assertEqual(labels, {"dispatcher", "handler", "review", "capture"})
        # 6 dispatcher + 5 handler + 3 review + 2 capture.
        self.assertEqual(len(results), 16)

    def test_check_cli_returns_zero(self):
        self.assertEqual(abi.main(["--check"]), 0)

    def test_report_cli_returns_zero(self):
        self.assertEqual(abi.main([]), 0)


class LiveMismatch(unittest.TestCase):
    """The live kernel.js create calls still exhibit the documented mismatch.

    This is a tripwire: all five committed create sites put the literal 0x40 in
    the arg2 status-output slot. If a future edit changes that (e.g. a real,
    console-validated fix), this test must be revisited rather than silently
    passing -- a create-call change to the kernel R/W path is exactly the kind of
    behaviour change the fork rules say not to make without a console.
    """

    def test_create_calls_found(self):
        live = abi.analyze_live()
        self.assertEqual(live["state"], "found")
        # The five committed sites: lines 180, 454, 1424, 1523, 1528.
        self.assertEqual(len(live["occurrences"]), 5)

    def test_every_site_has_bad_status_slot(self):
        live = abi.analyze_live()
        for occ in live["occurrences"]:
            self.assertEqual(occ["args"][1], "0x40")  # arg2 literal
            self.assertFalse(occ["conforms"])
            self.assertTrue(any("arg2" in f for f in occ["findings"]))

    def test_probe_site_has_all_three_findings(self):
        # The probe (line 180) is the one the audit quoted: arg1/arg2/arg3 all wrong.
        live = abi.analyze_live()
        probe = live["occurrences"][0]
        self.assertEqual(probe["args"], ["ipmi_param", "0x40", "ipmi_out", "0x40", "0"])
        self.assertEqual(len(probe["findings"]), 3)


class SpecConsistency(unittest.TestCase):
    """The spec records the same ABI, the open item, and the 'not applied' stance."""

    def setUp(self):
        self.assertTrue(SPEC.exists(), "spec file missing")
        self.text = SPEC.read_text(encoding="utf-8")

    def test_abi_slots_documented(self):
        for needle in (
            "4-byte status OUTPUT pointer",
            "command-block length, max 0x40",
            "if (uVar9 < 0x41)",
        ):
            self.assertIn(needle, self.text)

    def test_create_block_offsets_documented(self):
        for needle in (
            "copyinstr(uVar1, &local_58, 0x19, 0)",
            "copyin(param_2[2], &local_1c8, 0x150)",
            "NULL ⇒ EINVAL (0x16) before any client is allocated",
        ):
            self.assertIn(needle, self.text)

    def test_open_item_and_not_applied(self):
        self.assertIn("the create command NUMBER is unresolved", self.text)
        self.assertIn("DOCUMENTED, NOT APPLIED", self.text)
        self.assertIn("No console was contacted", self.text)

    def test_five_sites_recorded(self):
        self.assertIn("lines 180, 454, 1424, 1523, 1528", self.text)


# Node builds the documented corrected command block in a mocked stage arena and
# emits its byte layout; Python asserts the layout matches the spec, independently.
_NODE_BUILD = r"""
'use strict';
// Minimal stage arena: a bump allocator over a flat buffer, matching the
// semantics of exploit/native/arena.js (malloc zero-fills; write64 is LE).
const SIZE = 0x1000;
const mem = Buffer.alloc(SIZE);
let brk = 0x100;                       // pretend base offset
function malloc(n) { const p = brk; brk += (n + 7) & ~7; mem.fill(0, p, p + n); return p; }
function write8(p, v) { mem.writeUInt8(v & 0xff, p); }
function write64(p, v) { mem.writeBigUInt64LE(BigInt(v), p); }
function write_string(s) {
  const p = malloc(s.length + 1);
  for (let i = 0; i < s.length; i++) write8(p + i, s.charCodeAt(i));
  write8(p + s.length, 0);             // NUL
  return p;
}

// --- the documented corrected create probe (safe, non-allocating) ---
const CREATE_CMD = 0x100;              // symbolic; command number is an open item
const name = write_string("SvcProbe"); // <= 0x19 incl. NUL
const blk  = malloc(0x40);             // zeroed command block
write64(blk + 0x00, 0);                // handle
write64(blk + 0x08, name);             // +0x08 name ptr
write64(blk + 0x10, 0);                // +0x10 config ptr == NULL -> EINVAL, no alloc
const res  = malloc(4);                // 4-byte status output
const args = [CREATE_CMD, 0, res, blk, 0x18, 0];

const out = {
  args,
  len_ok: args[4] <= 0x40,
  blk_handle: Number(mem.readBigUInt64LE(blk + 0x00)),
  blk_name_ptr: Number(mem.readBigUInt64LE(blk + 0x08)),
  blk_config_ptr: Number(mem.readBigUInt64LE(blk + 0x10)),
  name_ptr: name,
  name_bytes: Array.from(mem.subarray(name, name + 9)),
  name_len: "SvcProbe".length,
};
process.stdout.write(JSON.stringify(out));
"""


class CorrectedBlockUnderNode(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_corrected_block_byte_layout(self):
        proc = subprocess.run(
            ["node", "-e", _NODE_BUILD], capture_output=True, text=True
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)

        cmd, a1, res, blk, length, a5 = out["args"]
        # arg0 cmd | arg1 id=0 | arg2 status-out ptr | arg3 block ptr | arg4 len | arg5 extra
        self.assertEqual(a1, 0)
        self.assertEqual(a5, 0)
        self.assertEqual(length, 0x18)
        self.assertTrue(out["len_ok"])
        self.assertLessEqual(length, 0x40)
        self.assertNotEqual(res, blk)
        self.assertGreater(res, 0)

        # command block: +0x00 handle=0, +0x08 -> name, +0x10 -> NULL config
        self.assertEqual(out["blk_handle"], 0)
        self.assertEqual(out["blk_name_ptr"], out["name_ptr"])
        self.assertGreater(out["blk_name_ptr"], 0)
        self.assertEqual(out["blk_config_ptr"], 0)

        # name string: "SvcProbe\0", <= 0x19 bytes
        self.assertEqual(bytes(out["name_bytes"]), b"SvcProbe\x00")
        self.assertLessEqual(out["name_len"] + 1, 0x19)


if __name__ == "__main__":
    unittest.main()
