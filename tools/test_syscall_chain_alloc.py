#!/usr/bin/env python3
"""Regression test for build_syscall_chain_buf's chain-buffer sizing.

Static audit (2026-12-11) found that `build_syscall_chain_buf` in
exploit/native/kernel.js reserved `qwords_per_call * calls.length + 4` qwords
but then emitted a trailing infinite-sleep block that is itself a full
`qwords_per_call` qwords (2*regs.length+3), overflowing the allocation by
`qwords_per_call - 4` qwords (88 bytes for regs.length==6) into un-reserved
arena space. arena.js (bump allocator) only bounds-checks against STAGE_SIZE,
so the overflow was silent and clobbered `inf_ts`, which is malloc'd
immediately after `buf`.

This test pins the invariant `reserve >= trailing-block size` directly from
the kernel.js source so the `+4` regression cannot reappear, and — where node
is available — executes the function with stub primitives and asserts that the
returned chain length never exceeds the buffer that was allocated for it.
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNEL_JS = os.path.join(ROOT, "exploit", "native", "kernel.js")


def _read_function():
    src = open(KERNEL_JS, encoding="utf-8").read()
    start = src.index("function build_syscall_chain_buf(calls) {")
    # Walk braces to find the matching close.
    depth = 0
    i = src.index("{", start)
    for j in range(i, len(src)):
        c = src[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return src[start : j + 1]
    raise AssertionError("could not delimit build_syscall_chain_buf")


class SyscallChainAllocTest(unittest.TestCase):
    def setUp(self):
        self.fn = _read_function()

    def test_regs_length_is_six(self):
        m = re.search(r"const regs = \[([^\]]*)\]", self.fn)
        self.assertIsNotNone(m, "regs array not found")
        regs_len = len([x for x in m.group(1).split(",") if x.strip()])
        self.assertEqual(regs_len, 6, "regs length changed; re-derive the sizing")

    def test_reserve_covers_trailing_block(self):
        # qwords_per_call formula.
        m = re.search(
            r"const qwords_per_call = 2 \+ regs\.length \* 2 \+ 1;", self.fn
        )
        self.assertIsNotNone(m, "qwords_per_call formula changed; re-derive")
        regs_len = 6
        qwords_per_call = 2 + regs_len * 2 + 1  # == 15

        # Trailing infinite-sleep block, computed analytically from its shape:
        #   em(pop_rax)+em(nanosleep)            = 2
        #   em(pop_rdi)+em(inf_ts)               = 2
        #   for i in 1..regs_len-1: em()+em()    = 2*(regs_len-1)
        #   em(syscall_wrapper)                  = 1
        trailing = 2 + 2 + 2 * (regs_len - 1) + 1
        self.assertEqual(
            trailing,
            qwords_per_call,
            "trailing block is expected to equal one call's shape",
        )

        # Confirm the trailing block still has that shape in the source, so the
        # analytic count stays valid.
        for marker in ("SYS.nanosleep", "inf_ts", "syscall_wrapper"):
            self.assertIn(marker, self.fn, "trailing-block shape changed")
        self.assertRegex(
            self.fn, r"for \(let i = 1; i < regs\.length; i\+\+\)"
        )

        # The reserve term added to `qwords_per_call * calls.length`.
        m = re.search(
            r"const total = qwords_per_call \* calls\.length \+ ([A-Za-z0-9_]+);",
            self.fn,
        )
        self.assertIsNotNone(m, "total allocation line changed; re-check sizing")
        term = m.group(1)
        reserve = qwords_per_call if term == "qwords_per_call" else int(term, 0)
        self.assertGreaterEqual(
            reserve,
            trailing,
            "chain buffer under-reserves the trailing sleep block "
            "(regression of the +4 bug)",
        )

    @unittest.skipUnless(shutil.which("node"), "node not available")
    def test_node_exec_no_oob_write(self):
        harness = (
            "let _addr = 0x100000; const _allocs = [];\n"
            "function malloc(n){ const base=(_addr+15)&~15; _addr=base+n;"
            " _allocs.push({base,size:n}); return base; }\n"
            "let _oob = null;\n"
            "function _inAnyAlloc(a){ for(const al of _allocs){"
            " if(a>=al.base && a+8<=al.base+al.size) return true; } return false; }\n"
            "function write64(a,v){ if(_oob===null && !_inAnyAlloc(a)) _oob=a; }\n"
            "const SYS = { nanosleep: 240 };\n"
            "const native_context = { targets: { pop_rax:1, pop_rdi:2,"
            " pop_rsi:3, pop_rdx:4, pop_rcx:5, pop_r8:6, pop_r9:7, ret:8,"
            " syscall_wrapper:9 } };\n"
            + self.fn
            + "\n"
            "const calls = [ {rax:1, address:10, args:[11,12,13,14,15,16]},"
            " {rax:2, address:20} ];\n"
            "const r = build_syscall_chain_buf(calls);\n"
            "const buf = _allocs[0];\n"
            "// Every write64 must land inside an allocation (buf or inf_ts).\n"
            "if (_oob !== null) {\n"
            "  console.log('OOB write at 0x'+_oob.toString(16)+' len='+r.len"
            "+' bufAlloc='+buf.size); process.exit(3);\n"
            "}\n"
            "// Returned chain must fit in the buffer it was allocated into.\n"
            "if (r.len > buf.size) {\n"
            "  console.log('len '+r.len+' > bufAlloc '+buf.size); process.exit(4);\n"
            "}\n"
            "console.log('OK len='+r.len+' bufAlloc='+buf.size);\n"
        )
        with tempfile.NamedTemporaryFile(
            "w", suffix=".js", delete=False
        ) as fh:
            fh.write(harness)
            path = fh.name
        try:
            res = subprocess.run(
                ["node", path], capture_output=True, text=True, timeout=30
            )
            self.assertEqual(
                res.returncode,
                0,
                "chain buffer overflow: %s%s" % (res.stdout, res.stderr),
            )
            self.assertIn("OK", res.stdout)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
