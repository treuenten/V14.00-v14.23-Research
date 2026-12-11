#!/usr/bin/env python3
"""Regression test for the ROP chain length guard in exploit/native/rop.js.

Until 2026-12-11 the ``ROP_TOO_LONG`` guard lived only in ``mount_pivot``,
which runs after the whole chain is written, so an over-long plan overwrote
the result region (at ``RESULT_OFF``) and could spill into the heap before the
guard aborted. The guard now runs inside ``emit``, before each write.

The source-shape checks always run; the behavioural check runs rop.js itself
under Node when Node is installed. Offline and read-only.
"""

from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent
ROP = ROOT / "exploit" / "native" / "rop.js"


class SourceShape(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = ROP.read_text(encoding="utf-8")

    def test_both_emit_closures_guard_before_writing(self):
        # Each emit closure must throw ROP_TOO_LONG before its stage_write64.
        pieces = self.text.split("const emit = (q) => {")
        self.assertEqual(len(pieces), 3, "expected two emit closures")
        for body in pieces[1:]:
            closure = body[: body.index("};")]
            self.assertIn("ROP_TOO_LONG", closure)
            self.assertLess(closure.index("ROP_TOO_LONG"), closure.index("stage_write64"))

    def test_limit_matches_result_offset(self):
        # ROP_LIMIT must equal RESULT_OFF so the chain cannot reach the results.
        self.assertIn("const ROP_H = 0x4000;", self.text)
        self.assertIn("const ROP_LIMIT = ROP_H + 0xA000;", self.text)  # 0xE000
        boot = (ROOT / "exploit" / "native" / "boot.js").read_text(encoding="utf-8")
        self.assertIn("const RESULT_OFF = 0xe000;", boot)


@unittest.skipUnless(shutil.which("node"), "node not installed")
class NodeBehaviour(unittest.TestCase):
    def test_overlong_plan_throws_before_touching_results(self):
        harness = r"""
          const ROP_LIMIT_EXPECTED = 0x4000 + 0xA000;
          let maxOffset = -1;
          globalThis.to_bigint = (v) => BigInt(v);
          globalThis.stage_view = {};
          globalThis.STAGE_K = 0x300;
          globalThis.stage_write32 = () => {};
          globalThis.stage_write64 = (_view, offset) => { if (offset > maxOffset) maxOffset = offset; };
          __SOURCE__
          const stage = { backing: 0 };
          const targets = { pop_rax: 1, pop_rdi: 2, pop_rsi: 3, pop_rdx: 4, pop_rcx: 5,
                            pop_r8: 6, pop_r9: 7, store_rax: 8, pop_rsp: 9, pivot_target: 10 };
          const plan = Array.from({ length: 320 }, () => ({ rax: 0, address: 0x800000000, args: [] }));
          let threw = "";
          try { build_call_sequence(stage, targets, plan, 0x1234, 0xe000); }
          catch (e) { threw = e.message; }
          console.log(JSON.stringify({ threw, maxOffset, limit: ROP_LIMIT_EXPECTED }));
        """
        script = harness.replace("__SOURCE__", ROP.read_text(encoding="utf-8"))
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
        import json
        result = json.loads(out.stdout)
        self.assertTrue(result["threw"].startswith("ROP_TOO_LONG"), result)
        # No write may land at or past ROP_LIMIT (== RESULT_OFF).
        self.assertLess(result["maxOffset"], result["limit"], result)


if __name__ == "__main__":
    unittest.main()
