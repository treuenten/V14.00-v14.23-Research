# kernel-recon - near-source reconstruction notes (PS5 14.22)

Open, honestly-graded reconstruction of the PS5 kernel attack surface, built from static analysis of the
14.22 kernel ELF (a 26,424-function map, 8,319 named, ~1,649 decompiled C files). It exists to make
kernel bug-hunting and offset work faster.

Grades used throughout: **[M]** measured on a retail console (committed anchor), **[R]** reported /
external, **[I]** inferred from static analysis.

**Firmware reality:** the 14.00 kernel is still encrypted (entropy 8.0, no ELF), so there is **no native
14.00 decompilation**. Every 14.00 offset here is a **carryover from 14.22 plus live-console anchors**,
never a measured 14.00 binary diff. Nothing here is kernel read/write or a working jailbreak.

## Files

| File | What it is |
|---|---|
| [NEAR_SOURCE_INDEX.md](NEAR_SOURCE_INDEX.md) | Navigation map of the 14.22 decompilation corpus by subsystem, and where each known bug lives. |
| [kernel_types_14.22.h](kernel_types_14.22.h) | Recovered struct layouts (ucred, proc, thread, filedesc, sysctl_oid, IPMI ConnectRequest, etc.) with per-field offsets and grades. |
| [OFFSETS_14.22_AND_1400_PORT.md](OFFSETS_14.22_AND_1400_PORT.md) | Key globals and zones (14.22 absolute + RVA) and the honest 14.00 carryover method. |
| [BUG_SURFACE.md](BUG_SURFACE.md) | Each known kernel lead -> mechanism -> functions/RVAs -> confirmed vs unproven. |
| [KASLR_OFFSETS_POINTERS_GUIDE.md](KASLR_OFFSETS_POINTERS_GUIDE.md) | How base/slide/offsets/kernel pointers work and how to derive them on 14.00. |
| [symbols_named_14.22.csv](symbols_named_14.22.csv) | The 8,319 named 14.22 functions (address, size, name, FreeBSD match, module). |

See also the graded proof-of-concept writeups in [`../POCs/`](../POCs/), including the
[namedobj heap-spray primitive](../POCs/11-namedobj-heap-spray-primitive.md) (graded `[R]` in this fork).

---

> **Fork note (2026-12-11).** Ported into this research fork from upstream commit `e7f02fe5`. Two
> grading points for this fork:
> - The namedobj heap-spray primitive is graded **[R] / [REPORTED]** here (live UDP telemetry, no
>   committed raw capture in this fork), not "confirmed [M]" - see the Lead 3 note in
>   [`BUG_SURFACE.md`](BUG_SURFACE.md), [`../POCs/11-namedobj-heap-spray-primitive.md`](../POCs/11-namedobj-heap-spray-primitive.md)
>   and [`../POCs/FORK_NOTES.md`](../POCs/FORK_NOTES.md) item 4. The same `[M]`->`[R]` reading applies to
>   the other live-telemetry rows in `BUG_SURFACE.md` (IPMI, AIO, `thr_*`, sysctl probes); see its
>   grading-reconciliation note.
> - This reconstruction **independently confirms two fork corrections**: (a) the KASLR globals use the
>   recomputed RVAs (`rootvnode 0x3E3B510`, `allproc 0x35B9EA0`, `pidhashtbl 0x35B9E38`), matching this
>   fork's run-17 fix to `exploit/native/kernel.js` and flagging the old `0x1E3B510`-style values as a
>   base-confusion error; and (b) the AF_ROUTE `RTA_AUTHOR` leak is a read-only per-boot slide, **grade
>   S for boot A** with the five-boot/absolute claims reporter-only, distinct from CVE-2026-3038 - the
>   position this fork committed (see
>   [`../findings/kernel/af_route_leak_status.md`](../findings/kernel/af_route_leak_status.md) and
>   [`../findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md`](../findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md)).
> Nothing here is kernel R/W or a jailbreak (the file's own header says so).
