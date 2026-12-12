# syscall 622 (ipmimgr_call) ABI — pinned from committed decompilation

Date: 2026-12-12. Offline, read-only. Author grade legend: [M] measured from a
committed artifact in this tree, [R] reported by a committed runtime capture,
[I] inferred (consistent with the evidence but not directly shown), open =
not resolved by anything committed here.

## Why this file exists

`findings/kernel/kernel_rw_gap_audit_2026-12-05.md` (§ "Current H5 probe reality")
states, in prose, that **the syscall-622 argument layout used by the IPMI probe
is wrong**. That audit cited host-side paths (`M:\…\sys622_ipmimgr_call.c`,
`decomp_ipmi/ipmicmd_808fdaf0.c`) that are not all committed under those names.
This file pins the same conclusion against artifacts that **are** committed in
this fork, so the ABI and the live mismatch cannot drift silently. It changes
**no live code**: the IPMI/H5 path's correctness depends on a console run (see
"Scope" below), so the fix is documented, not applied — the same discipline used
for `AFROUTE_FIRING_RECIPE_SPEC_2026-12-12.md` and `PHASE_D_MIN_PAYLOAD_2026-12-12.md`.

A machine check of every anchor below lives in
`tools/ipmi_sys622_abi_crosscheck.py` (`--check`) with a regression test in
`tools/test_ipmi_sys622_abi_crosscheck.py` (registered in the offline gate).

## Committed evidence

| What | Committed artifact | Base |
|---|---|---|
| Dispatcher pseudocode | `details/kernel_handlers/decompiled/sys_622_deep.c` (from `deep_622.bin`, SHA-256 `aa1748307e2ed3e489b43664631fbf30aa9178bc2ac5668580225337cb0db258`, RVA `0x7dcd40`) | 13.60 |
| Dispatcher analysis | `details/kernel_handlers/analysis/sys_622_deep.md` | 13.60 |
| `syscallCreateClient` handler | `details/kernel-decomp/decomp_ipmi/ipmicmd_808fdaf0.c` (`@ ffffffff808fdaf0`) | 14.22 |
| `ipmi_create_kid` (internal) | `details/kernel-decomp/decomp_ipmi/ipmi_create_kid.c` (`@ ffffffff80816c00`) | 14.22 |
| Static syscall review | `findings/kernel/sony_syscalls_review.md` (lines 140, 176) | 14.22 |
| Runtime capture | `details/phase17_new_vectors/241a_sys622_layout_20261021_211732.txt` (PID 242) | 14.10 |

The live code under review is `exploit/native/kernel.js` (the committed
source-of-record IPMI probe). `exploit/poc/payload.js` does **not** issue 622 —
it is the "V11 RAGE" mmap/SGDT/GDT/socket batch; the only committed 622 call
sites are in `kernel.js`.

## The dispatcher ABI (6 arguments) — [M] + [R]

`sys_622(td, uint *args)` reads the six userland arguments as 8-byte slots. From
`sys_622_deep.c`:

```
uVar3 = *(undefined8 *)(param_2 + 4);   // arg2  (+0x10)
uVar6 = *param_2;                        // arg0  (+0x00)
uVar2 = param_2[2];                      // arg1  (+0x08)
uVar4 = *(undefined8 *)(param_2 + 6);    // arg3  (+0x18)
uVar9 = *(ulong *)(param_2 + 8);         // arg4  (+0x20)
...
if (uVar9 < 0x41) { ... }                // arg4 length gate: max 0x40
...
copyout(&local_7c, uVar3, 4);            // exit: 4-byte status -> arg2
```

(The raw pseudocode names the copyout and copyin helpers with Ghidra window-
relative thunk tokens — those offsets are into `deep_622.bin`, not kernel VAs, so
they are resolved to `copyout`/`copyin` here rather than quoted as addresses.)

| Slot | Role | Evidence |
|---|---|---|
| arg0 (+0x00) | command code | `uVar6 = *param_2`; dispatch on ranges 0x100/0x201/0x271/0x302/0x372/0x400/0x520 |
| arg1 (+0x08) | sub-command / client id | `uVar2 = param_2[2]`, forwarded to handlers as `uVar2` |
| **arg2 (+0x10)** | **4-byte status OUTPUT pointer** | `uVar3`; dispatcher `copyout(&local_7c, uVar3, 4)` at exit |
| arg3 (+0x18) | secondary user address / copyin source | `uVar4`; `sub_007ddbb0(uVar4, local_78, len)` on the 0x372 path |
| **arg4 (+0x20)** | **command-block length, max 0x40** | `uVar9`; `if (uVar9 < 0x41)` |
| arg5 (+0x28) | additional parameter | read by some handlers |

`sony_syscalls_review.md:140` corroborates: *"parameter block length must be
0x40 or less and is copied into a zeroed 0x40-byte stack buffer."*

**Reconciliation note (honest).** The 13.60 analysis note labels arg2 as the
"user buffer (input)". The 14.22 dispatcher pseudocode and the 14.10 runtime
capture both show arg2 is where the kernel **copies the 4-byte status out**
(`copyout(..., arg2, 4)`), i.e. an **output** pointer, not an input buffer. The
two are not in conflict: the note's own §5/§6 describe copy-out-of-result
patterns; "input" there is loose wording. The reachability probe and the capture
read the status from the arg2 buffer, which only works if arg2 is the output
pointer. This spec treats arg2 as the 4-byte status output pointer.

### Runtime corroboration — [R]

`241a_sys622_layout_20261021_211732.txt` (PID 242, 14.10 game process), with the
status buffer in **arg2** and the size in **arg4**:

```
[A] size gate, cmd 0x100
  size=0x40   ret=0x0  buf[0]=0x8002004E      <- dispatched; IPMI "auth required" status
  size=0x41   ret=0x0  buf[0]=0x800E0001      <- over the 0x40 gate: the dispatcher default
  size=0x100  ret=0x0  buf[0]=0x800E0001
```

`buf[0]=0x800E0001` at `size=0x41` is exactly the dispatcher's initial
`uVar8 = 0x800e0001` (sys_622_deep.c), returned when `uVar9 < 0x41` fails — a
direct match between the decompiled gate and the observed bytes, and proof that
arg2 is the slot the status is written to and arg4 is the length slot.

## The `syscallCreateClient` command block — [M]

`ipmicmd_808fdaf0` (`@ ffffffff808fdaf0`, 14.22) receives a command block
`param_2` (user pointer) and a result pointer `param_3`:

```
uVar1 = param_2[1];                               // +0x08
copyinstr(uVar1, &local_58, 0x19, 0);             // name string, max 0x19 bytes
...
if (param_2[2] == 0) { ... EINVAL path ... }      // +0x10 == NULL -> error 0x16, NO client alloc
else {
  copyin(param_2[2], &local_1c8, 0x150);          // 0x150-byte config
  ... validation, then ipmi_create_kid(0x8004, &local_58, &local_1cc, &local_1d8);
  *param_3 = local_1cc;                            // created client id
}
```

| Block offset | Field | Evidence |
|---|---|---|
| +0x00 | handle (first qword, echoed in telemetry) | `*param_2` |
| **+0x08** | **pointer to NUL-terminated client name (≤ 0x19 bytes)** | `copyinstr(param_2[1], …, 0x19, 0)` |
| **+0x10** | **pointer to a 0x150-byte config; NULL ⇒ EINVAL (0x16) before any client is allocated** | `if (param_2[2] == 0)` / `copyin(param_2[2], …, 0x150)` |

`sony_syscalls_review.md:176` corroborates: *"`syscallCreateClient`
(`0xffffffff808fdaf0`) copies in a 0x150-byte config … Names are copied with a
0x19 limit."* The config validation (sync slots ≤ 16, sizes ≤ 0x100000 / 0xfc00,
queue sizes 1…0x80000) is in the handler's cascade of range checks.

## The live mismatch — `exploit/native/kernel.js`

**All five** create sites (lines 180, 454, 1424, 1523, 1528) build the call with
the same shape — the mismatch is systematic, not a one-off in the probe the audit
quoted:

```js
kern_syscall(SYS.ipmi, [IPMI_CMD.create_client, ipmi_param, 0x40, ipmi_out, 0x40, 0]);
//                       arg0                     arg1        arg2  arg3      arg4  arg5
```

Measured against the ABI above:

1. **arg2 = `0x40`** — arg2 is the 4-byte status **output pointer**. A literal
   `0x40` is not a valid user address, so the dispatcher's `copyout(…, 0x40, 4)`
   cannot succeed and the create status is never returned. [M]
2. **arg3 = `ipmi_out`** (a freshly `malloc(0x40)`, zero-filled) — arg3 is the
   copyin source / command block. The intended input (`ipmi_param`) sits in the
   **arg1** slot instead. So the command block the handler sees is all zeros:
   name ptr (+0x08) = 0 and config ptr (+0x10) = 0. With +0x10 == 0 the handler
   takes the EINVAL path **before** allocating a client (and copyinstr from a
   NULL name would fault first). Either way no client is created. [M] on the
   zero contents; [I] on which errno fires first.
3. **arg4 = `0x40`** — this slot (length) is within the ≤ 0x40 gate, so arg4 is
   the one slot that is correct by luck.

This is why the audit says the 10-call sequential batch "cannot validate H5": the
first create never produces a client, so connect/disconnect/destroy operate on a
client id that was never returned.

## Corrected (safe, non-allocating) create probe — DOCUMENTED, NOT APPLIED

The minimal ABI-correct shape that is **safe offline reasoning** (it deliberately
returns before allocating, by passing a NULL config at +0x10):

```js
// one command block (<= 0x40 bytes), built in the stage arena:
const name = write_string("SvcProbe");      // <= 0x19 bytes incl. NUL
const blk  = malloc(0x40);                   // zero-filled command block
write64(blk + 0x00, 0);                      // handle
write64(blk + 0x08, name);                   // +0x08 -> name string  (copyinstr, <= 0x19)
write64(blk + 0x10, 0);                       // +0x10 -> config == NULL -> EINVAL 0x16, no alloc
const res  = malloc(4);                       // 4-byte status output
// arg0 cmd, arg1 id, arg2 status-out, arg3 block, arg4 len (<=0x40), arg5 extra
kern_syscall(SYS.ipmi, [CREATE_CMD, 0, res, blk, 0x18, 0]);
```

Reading the result: the dispatcher copies 4 bytes to `res`; a create that reached
the handler and was rejected for a NULL config returns status `0x16` (EINVAL) in
`res`, distinguishable from the `0x800E0001` "bad length" default and the
`0x8002004E` "auth required" status. That three-way distinction is exactly what a
single safe console call could confirm — and nothing here asserts it has.

### Open item — the create command NUMBER is unresolved [open]

`exploit/native/kernel.js` uses `IPMI_CMD.create_client = 2`. The dispatcher routes
`syscallCreateClient` (`0x808fdaf0`) through a jump table whose per-index targets
are **not** recovered in the committed pseudocode (`WARNING: Could not emulate
address calculation` at the table reads). So `CREATE_CMD` above is left symbolic:
the committed evidence does **not** confirm that command `2` reaches `0x808fdaf0`,
and it does not supply the correct number either. The only 622 command with a
committed, reachable, non-lethal capture is `0x100` (a status query, table 1 —
see the reachability probe `probes/phase13_webkit/p900_sys622_reachability.js`).
Resolving which command selects `0x808fdaf0` needs either the jump-table bytes
read out or a guarded console probe; it is **not** guessed here.

## Scope and grading

- ABI argument slots (arg2 output, arg3 copyin source, arg4 len ≤ 0x40): **[M]**,
  agreeing across the 13.60 dispatcher decomp, the 14.22 static review, and the
  14.10 runtime capture.
- `syscallCreateClient` block offsets (+0x08 name ≤0x19, +0x10 config 0x150,
  NULL ⇒ EINVAL before alloc): **[M]** from the 14.22 handler decomp, corroborated
  by the 14.22 review.
- Mapping of createClient's command block onto **arg3** specifically: **[I]**
  (consistent with arg3 = copyin source and the audit; the jump-table register
  setup is not recovered).
- Correct create command NUMBER, and applicability to the live 14.00 chain
  (14.22 offsets assumed == 14.00 until a console confirms): **[open]**.

No console was contacted. No live exploit behaviour was changed. This file and its
checker only pin what the committed artifacts already show, so the audit's
"the argument layout is wrong" cannot regress unnoticed and the corrected shape is
on record for the next guarded console session.
