#!/usr/bin/env python3
"""Regression test for exploit/poc/payload_phase_d_min.js.

payload_phase_d_min.js is a STAGED ALTERNATE (not wired into the chain): a strict
subset of exploit/poc/payload.js that keeps only socket/sendto/nanosleep for a
clean Phase-D (claim C) console test, dropping the mmap-RWX / SGDT / GDT-gadget
path and issuing no IPMI call. These checks pin that shape so it cannot drift:
the batch is exactly socket(97) + sendto(133)xN + nanosleep(240), every call goes
through the syscall wrapper (no gadget addresses), the exfil target is
parameterised, and no mmap/IPMI/gadget literal is present. Source shape is checked
in pure Python; the built call list is checked under Node when Node is installed.
Proves nothing about hardware; whether the batch fires needs a console. Offline.
"""

import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAYLOAD = ROOT / "exploit" / "poc" / "payload_phase_d_min.js"


def _src() -> str:
    return PAYLOAD.read_text(encoding="utf-8")


class SourceShape(unittest.TestCase):
    def test_file_exists(self):
        self.assertTrue(PAYLOAD.is_file(), f"missing {PAYLOAD}")

    def test_has_entry_points_and_config(self):
        src = _src()
        self.assertIn("function poc_run()", src)
        self.assertIn("function poc_run_phase_d_min", src)
        self.assertIn("PHASE_D_CONFIG", src)

    def test_only_the_three_minimal_syscalls_are_constructed(self):
        src = _src()
        self.assertIn("pdmin_syscall(97", src)   # socket
        self.assertIn("pdmin_syscall(133", src)  # sendto
        self.assertIn("pdmin_syscall(240", src)  # nanosleep

    def test_no_mmap_ipmi_or_gadget_path(self):
        # The whole point of the trim: none of the RAGE-batch tokens may appear
        # (mmap 477, IPMI 622, the fixed RWX address, the SGDT opcode, the store/
        # load gadget targets). The header prose is worded to avoid them too, so
        # this is a whole-file check.
        src = _src()
        for bad in ("477", "622", "0x300000000", "C307010F", "FORGE", ".store", ".load"):
            self.assertNotIn(bad, src, f"unexpected RAGE-batch token {bad!r}")

    def test_exfil_target_is_parameterised(self):
        src = _src()
        self.assertIn("dst_ip", src)
        self.assertIn("dst_port", src)
        # sockaddr_in built with network-order port and AF_INET
        self.assertIn("write8(sa, 16)", src)
        self.assertIn("write8(sa + 1, 2)", src)


_HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync(__PAYLOAD__, 'utf8');

const BACKING = 0x40000000, SIZE = 0x100000;
const buf = Buffer.alloc(SIZE);
let heap = 0x1000;
const off = (a) => a - BACKING;
const sandbox = {
  native_context: { stage: { backing: BACKING }, targets: { syscall_wrapper: 0x1111 } },
  malloc(n) { const a = BACKING + ((heap + 15) & ~15); heap = (a - BACKING) + n; return a; },
  write8(a, v) { buf.writeUInt8(Number(v) & 0xff, off(a)); },
  write16(a, v) { buf.writeUInt16LE(Number(v) & 0xffff, off(a)); },
  write32(a, v) { buf.writeUInt32LE(Number(v) >>> 0, off(a)); },
  write64(a, v) { buf.writeBigUInt64LE(BigInt(v), off(a)); },
  write_string(a, s) { const b = Buffer.from(String(s), 'utf8'); b.copy(buf, off(a)); buf.writeUInt8(0, off(a) + b.length); },
};
vm.createContext(sandbox);
vm.runInContext(code, sandbox);

function build(cfg) {
  heap = 0x1000;
  const calls = sandbox.poc_run_phase_d_min(cfg);
  const sendtos = calls.filter(c => c.rax === 133);
  const saAddr = sendtos[0].args[4];
  const sab = [...buf.subarray(off(saAddr), off(saAddr) + 8)];
  return {
    len: calls.length,
    rax: calls.map(c => c.rax),
    addrs_all_wrapper: calls.every(c => c.address === 0x1111),
    args_all_arrays: calls.every(c => Array.isArray(c.args)),
    socket_args: calls[0].args,
    sendto_fds: sendtos.map(c => c.args[0]),
    sendto_flags: sendtos.map(c => c.args[3]),
    sendto_salen: sendtos.map(c => c.args[5]),
    last_rax: calls[calls.length - 1].rax,
    sockaddr8: sab,
  };
}

const cfg1 = { dst_ip: [203, 0, 113, 50], dst_port: 0x1234, fds: [7, 9], marker: 'ABCD', sleep_seconds: 3 };
const cfg2 = { dst_ip: [203, 0, 113, 1], dst_port: 0x5678, fds: [5], marker: 'XY', sleep_seconds: 1 };
console.log(JSON.stringify({ a: build(cfg1), b: build(cfg2) }));
"""


class BuiltBatchUnderNode(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_built_call_list(self):
        script = _HARNESS.replace("__PAYLOAD__", json.dumps(str(PAYLOAD)))
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
        res = json.loads(out.stdout)
        a, b = res["a"], res["b"]

        # cfg1: socket + 2 sendto + nanosleep, in order
        self.assertEqual(a["len"], 4)
        self.assertEqual(a["rax"], [97, 133, 133, 240])
        self.assertTrue(a["addrs_all_wrapper"], "a gadget address slipped in")
        self.assertTrue(a["args_all_arrays"])
        self.assertEqual(a["socket_args"], [2, 2, 0])          # AF_INET, SOCK_DGRAM, 0
        self.assertEqual(a["sendto_fds"], [7, 9])              # from cfg.fds
        self.assertEqual(a["sendto_flags"], [0, 0])
        self.assertEqual(a["sendto_salen"], [16, 16])
        self.assertEqual(a["last_rax"], 240)                   # nanosleep last
        # sockaddr_in: len, AF_INET, port 0x1234 network order, 203.0.113.50
        self.assertEqual(a["sockaddr8"], [16, 2, 0x12, 0x34, 203, 0, 113, 50])

        # no RAGE-batch syscalls anywhere
        for r in a["rax"] + b["rax"]:
            self.assertIn(r, (97, 133, 240))

        # cfg2: parameterisation actually changes the datagram target
        self.assertEqual(b["len"], 3)                          # 1 socket + 1 sendto + 1 sleep
        self.assertEqual(b["sockaddr8"], [16, 2, 0x56, 0x78, 203, 0, 113, 1])
        self.assertNotEqual(a["sockaddr8"], b["sockaddr8"])


if __name__ == "__main__":
    unittest.main()
