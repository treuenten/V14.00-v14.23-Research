#!/usr/bin/env python3
"""Cross-check the syscall-622 (ipmimgr_call) ABI against committed artifacts.

Offline, read-only. Pins the conclusion of
findings/kernel/kernel_rw_gap_audit_2026-12-05.md ("the syscall-622 argument
layout is wrong") against decompilation and a runtime capture that ARE committed
in this fork, and reports the live exploit/native/kernel.js mismatch, so neither
the ABI evidence nor the known mismatch can drift silently.

It changes no live code. The full statement of the ABI, its grades, and the
corrected (documented, not applied) probe shape live in
findings/kernel/IPMI_SYS622_ABI_SPEC_2026-12-12.md.

Checks (each is an "anchor" — a verbatim invariant that must still be present):

  dispatcher  details/kernel_handlers/decompiled/sys_622_deep.c
              arg2 read (+0x10), arg3 read (+0x18), arg4 read (+0x20),
              the  if (uVar9 < 0x41)  length gate, the 0x800e0001 default,
              and the exit  copyout(..., arg2, 4).
  handler     details/kernel-decomp/decomp_ipmi/ipmicmd_808fdaf0.c
              @ ffffffff808fdaf0, copyinstr(param_2[1], .., 0x19),
              the param_2[2]==0 EINVAL path, copyin(param_2[2], .., 0x150).
  review      findings/kernel/sony_syscalls_review.md
              the 0x40 block-length sentence and the syscallCreateClient line.
  capture     details/phase17_new_vectors/241a_sys622_layout_20261021_211732.txt
              size=0x40 -> 0x8002004E and size=0x41 -> 0x800E0001.
  live        exploit/native/kernel.js
              the create call; report its arg2/arg3/arg1 slots vs the ABI.

Usage:
    python3 tools/ipmi_sys622_abi_crosscheck.py           # human report
    python3 tools/ipmi_sys622_abi_crosscheck.py --check   # report + exit code

Exit code (``--check``): 0 when every decomp/capture/review anchor is present
(the evidence has not drifted); 1 when any anchor is missing. The live-call state
is reported either way and never fails the run on its own: a future, console-
validated fix to kernel.js should not break this gate.
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DISPATCHER = ROOT / "details" / "kernel_handlers" / "decompiled" / "sys_622_deep.c"
HANDLER = ROOT / "details" / "kernel-decomp" / "decomp_ipmi" / "ipmicmd_808fdaf0.c"
CREATE_KID = ROOT / "details" / "kernel-decomp" / "decomp_ipmi" / "ipmi_create_kid.c"
REVIEW = ROOT / "findings" / "kernel" / "sony_syscalls_review.md"
CAPTURE = ROOT / "details" / "phase17_new_vectors" / "241a_sys622_layout_20261021_211732.txt"
LIVE = ROOT / "exploit" / "native" / "kernel.js"
SPEC = ROOT / "findings" / "kernel" / "IPMI_SYS622_ABI_SPEC_2026-12-12.md"


def _norm(text):
    """Collapse runs of whitespace so anchors are robust to reflow."""
    return re.sub(r"\s+", " ", text)


# Each anchor: (artifact label, Path, human description, substring in normalized text).
ANCHORS = [
    ("dispatcher", DISPATCHER, "arg2 read at +0x10 (*(u8*)(param_2 + 4))",
     "uVar3 = *(undefined8 *)(param_2 + 4);"),
    ("dispatcher", DISPATCHER, "arg3 read at +0x18 (*(u8*)(param_2 + 6))",
     "uVar4 = *(undefined8 *)(param_2 + 6);"),
    ("dispatcher", DISPATCHER, "arg4 read at +0x20 (*(u8*)(param_2 + 8))",
     "uVar9 = *(ulong *)(param_2 + 8);"),
    ("dispatcher", DISPATCHER, "length gate: if (uVar9 < 0x41) (max 0x40)",
     "if (uVar9 < 0x41) {"),
    ("dispatcher", DISPATCHER, "dispatcher default status 0x800e0001",
     "uVar8 = 0x800e0001;"),
    ("dispatcher", DISPATCHER, "exit copyout of 4-byte status to arg2 (uVar3)",
     "func_0x002591d0(&local_7c,uVar3,4);"),
    ("handler", HANDLER, "syscallCreateClient @ ffffffff808fdaf0",
     "ipmicmd_808fdaf0 @ ffffffff808fdaf0"),
    ("handler", HANDLER, "name copyinstr from +0x08 (param_2[1]), limit 0x19",
     "copyinstr(uVar1,&local_58,0x19,0);"),
    ("handler", HANDLER, "config pointer +0x10 (param_2[2]) == 0 branch",
     "if (param_2[2] == 0) {"),
    ("handler", HANDLER, "config copyin 0x150 bytes from +0x10",
     "copyin(uVar1,&local_1c8,0x150);"),
    ("handler", HANDLER, "creates type 0x8004 client via ipmi_create_kid",
     "ipmi_create_kid(0x8004,&local_58,&local_1cc,&local_1d8);"),
    ("review", REVIEW, "static review: block length must be 0x40 or less",
     "parameter block length must be 0x40 or less"),
    ("review", REVIEW, "static review: syscallCreateClient @ 808fdaf0 / 0x150 config",
     "`syscallCreateClient` (`0xffffffff808fdaf0`) copies in a 0x150-byte config"),
    ("review", REVIEW, "static review: names copied with a 0x19 limit",
     "Names are copied with a 0x19 limit."),
    ("capture", CAPTURE, "241a: size=0x40 dispatches, buf[0]=0x8002004E",
     "size=0x40   ret=0x0_00000000             buf[0]=0x8002004E"),
    ("capture", CAPTURE, "241a: size=0x41 over gate, buf[0]=0x800E0001",
     "size=0x41   ret=0x0_00000000             buf[0]=0x800E0001"),
]

# The live create call, as currently committed in kernel.js.
LIVE_CREATE_RE = re.compile(
    r"kern_syscall\(SYS\.ipmi,\s*\[IPMI_CMD\.create_client,\s*"
    r"([^,]+),\s*([^,]+),\s*([^,]+),\s*([^,]+),\s*([^\]]+)\]\)"
)


def check_anchors():
    """Return (results, ok) where results is a list of (label, desc, present)."""
    results = []
    ok = True
    for label, path, desc, needle in ANCHORS:
        if not path.exists():
            results.append((label, desc + " [FILE MISSING: %s]" % path.name, False))
            ok = False
            continue
        present = _norm(needle) in _norm(path.read_text(encoding="utf-8", errors="replace"))
        results.append((label, desc, present))
        if not present:
            ok = False
    return results, ok


def analyze_live():
    """Classify the live kernel.js create call against the ABI.

    Returns a dict describing each occurrence's slots, or a 'missing' marker.
    """
    if not LIVE.exists():
        return {"state": "missing"}
    text = LIVE.read_text(encoding="utf-8", errors="replace")
    matches = LIVE_CREATE_RE.findall(text)
    if not matches:
        return {"state": "no-create-call"}
    occ = []
    for arg1, arg2, arg3, arg4, arg5 in matches:
        arg1, arg2, arg3, arg4, arg5 = (a.strip() for a in (arg1, arg2, arg3, arg4, arg5))
        findings = []
        # arg2 is the 4-byte status OUTPUT pointer; a bare length literal is wrong.
        if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", arg2):
            findings.append(
                "arg2 (status-out ptr) holds the literal %s, not a user pointer" % arg2)
        # arg3 is the command block; the zeroed 'ipmi_out' is the wrong buffer,
        # and the intended input sits in the arg1 (id) slot.
        if arg3 == "ipmi_out":
            findings.append(
                "arg3 (command block) is the zeroed output buffer 'ipmi_out'")
        if arg1 == "ipmi_param":
            findings.append(
                "arg1 (id slot) holds the input buffer 'ipmi_param'")
        conforms = not findings
        occ.append({
            "args": [arg1, arg2, arg3, arg4, arg5],
            "findings": findings,
            "conforms": conforms,
        })
    return {"state": "found", "occurrences": occ}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="exit nonzero if any decomp/capture/review anchor is missing")
    args = ap.parse_args(argv)

    results, ok = check_anchors()

    print("syscall-622 (ipmimgr_call) ABI cross-check")
    print("=" * 60)
    print("Spec: findings/kernel/IPMI_SYS622_ABI_SPEC_2026-12-12.md")
    print()
    print("ABI (6 args): arg0 cmd | arg1 id | arg2 4-byte status OUT |")
    print("              arg3 command-block ptr | arg4 len (<=0x40) | arg5 extra")
    print("createClient block: +0x08 name ptr (<=0x19) | +0x10 config ptr (0x150; NULL->EINVAL)")
    print()

    by_label = {}
    for label, desc, present in results:
        by_label.setdefault(label, []).append((desc, present))

    total = len(results)
    present_count = sum(1 for _, _, p in results if p)
    for label in ("dispatcher", "handler", "review", "capture"):
        rows = by_label.get(label, [])
        print("[%s]" % label)
        for desc, present in rows:
            print("   %s %s" % ("OK " if present else "MISSING", desc))
        print()

    live = analyze_live()
    print("[live] exploit/native/kernel.js create call")
    if live["state"] == "missing":
        print("   MISSING file")
    elif live["state"] == "no-create-call":
        print("   no IPMI_CMD.create_client call found (code may have been refactored)")
    else:
        for i, occ in enumerate(live["occurrences"]):
            print("   occurrence %d: args=[create_client, %s]" % (i + 1, ", ".join(occ["args"])))
            if occ["conforms"]:
                print("      -> conforms to the ABI (no mismatch detected)")
            else:
                for f in occ["findings"]:
                    print("      MISMATCH: %s" % f)
    print()

    print("anchors present: %d/%d" % (present_count, total))
    if ok:
        print("RESULT: all committed ABI evidence present (no drift).")
    else:
        print("RESULT: evidence DRIFT -- an anchor is missing; see MISSING rows above.")

    if args.check:
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
