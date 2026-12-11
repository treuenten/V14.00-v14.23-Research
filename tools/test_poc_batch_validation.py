#!/usr/bin/env python3
"""Regression test for the POC batch check in exploit/native/boot.js.

Until 2026-12-11 the check pushed each poc_run() call as it validated it, so
a bad call left the calls before it queued to run after POC_ERR. It also
accepted address 0, the value of the load gadget target on firmwares that do
not define one. These checks run the check's logic under Node when Node is
installed, and check the source shape otherwise. Offline.
"""

from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent
BOOT = ROOT / "exploit" / "native" / "boot.js"
PAYLOAD = ROOT / "exploit" / "poc" / "payload.js"


def validation_block() -> str:
    text = BOOT.read_text(encoding="utf-8")
    # From the plan check through the brace that closes its try block.
    start = text.index("if (plan !== null && plan !== undefined) {")
    end = text.index("catch (poc_error) {", start)
    return text[start:end]


class PocBatchValidation(unittest.TestCase):
    def test_plan_is_checked_before_any_call_is_queued(self):
        block = validation_block()
        self.assertNotIn("calls.push(call)", block)
        self.assertIn("calls.push(...plan)", block)
        self.assertLess(block.index("throw new Error('POC_CALL')"), block.index("calls.push(...plan)"))

    def test_address_zero_is_rejected(self):
        self.assertRegex(validation_block(), r"call\.address <= 0")

    def test_payload_refuses_to_run_without_load_gadget(self):
        self.assertIn("if (!t.load) throw new Error('POC_NO_LOAD_GADGET');", PAYLOAD.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_block_behaviour_under_node(self):
        script = (
            "function run(plan){const calls=[{address:1,args:[]}];"
            "try{" + validation_block() + "catch(e){}return calls.length;}"
            "const g={address:0x800000000,args:[]};"
            "console.log([run([g,g,{address:0.5,args:[]},g]),run([g,{address:0,args:[]}]),run([g,g])].join(','));"
        )
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout.strip(), "1,1,3")


if __name__ == "__main__":
    unittest.main()
