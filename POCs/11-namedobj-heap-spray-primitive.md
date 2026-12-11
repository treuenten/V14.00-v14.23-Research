# POC 11: kernel heap-spray / groom primitive - namedobj_create/delete (557/558)

> **Fork note (2026-12-11):** Ported from upstream with grades corrected to this fork's committed
> evidence (fork decision #1: downgrade overstated claims to what the captures show, dated, no silent
> rewrite of upstream's technical content). Two divergences from the upstream text:
>
> - **Grade `[M]` -> `[R]`.** The create / delete / reclaim runtime confirmation is **live UDP beacon
>   telemetry** (2026-12-05), which this fork grades **`[REPORTED]`** (not `[M]`
>   measured-with-committed-raw-capture). See this fork's `../findings/state/DISCOVERIES.md` **L95**
>   (`namedobj_create(557) WORKS`), **L96** (`namedobj_delete(558)` + the `0x9F -> 0x209F` reclaim),
>   and **L124** (the 130 `create` + 130 `delete` chain). The sibling evf rows are **L107-L109**; the
>   UMA-magazine reliability caveat is **L243**. (Upstream cited L72/L73/L101/L84-86/L220 - those are
>   upstream-relative line numbers and do not match this fork's `DISCOVERIES.md`.)
> - **The decomp layout (§2-§3, §5) is `[I]` and mostly NOT in this fork's committed corpus.** The
>   function addresses `sys_namedobj_create @ 0xffffffff80ceee40` / `sys_namedobj_delete @ 0xffffffff80ceefc0`
>   are now corroborated by the ported `kernel-recon/symbols_named_14.22.csv` (as `[I]` decomp
>   symbol-table entries, size 381 / 168; **updated 2026-12-11** when `kernel-recon/` was ported from
>   upstream `e7f02fe5`). But the decomp C files `sys557_namedobj_create.c` / `sys558_namedobj_delete.c`
>   and the malloc zone `0xffffffff82aca850` are **still not present in this fork's committed corpus** -
>   this fork holds no `sys55x` namedobj decomp files, and its own
>   `../findings/state/HANDOFF_2026-12-05.md` records the `sys557_namedobj_create.c` source as living on
>   an external `M:\PS5\V14.22\...` path, never committed here. The §2-§5 layout (field offsets, the
>   zone) is reproduced from upstream as **`[I]` inferred**, unverified in this fork.

**Status: the alloc / free / reclaim cycle is REPORTED on retail 14.00 `[R]`** (live UDP telemetry,
multiple fires, 2026-12-05; `../findings/state/DISCOVERIES.md` L95, L96, L124, and the
"NEW PRIMITIVE: namedobj_create/delete (557/558)" section of `../findings/state/STATUS.md`). This is a
heap grooming / spray primitive. It is **not** a kernel memory-corruption primitive, **not** a
use-after-free, and **not** kernel read/write by itself. The forward leads from it (arbitrary-free,
type confusion) are **[I] inferred / unproven**.

Grades: [R] reported from live-console telemetry (no committed raw capture in this fork); [I] inferred
from static decompilation (reproduced from upstream; the namedobj decomp is not in this fork's corpus).
Offsets/zones below are from the 14.22 decompilation; the live confirmation is on 14.00.

---

## 1. What the primitive gives you

Three controllable operations on the kernel 32-byte `malloc` zone, all reachable from the WebKit/loader
sandbox with **no credential gate**:

- **Allocate** (`namedobj_create`, syscall 557): makes two zone allocations and returns a
  kernel-assigned ID. You control 8 bytes of content and the 32-byte name buffer.
- **Free** (`namedobj_delete`, syscall 558): frees both allocations by ID.
- **Reclaim**: a `create` after a `delete` re-uses the freed slot. Confirmed end to end on 14.00:
  ID `0x9F` freed, then re-created into the same slot with the generation bumped to `0x209F`
  (same low 16 bits `0x9F`, generation `+0x20`). [R]

Confirmed scale on 14.00: 8 objects in one chain [R]; and a 270-call chain of 130 `create` + 130
`delete` (IDs `0x9F`..`0x120`), all succeeding, in a single ROP batch [R]
(`../findings/state/DISCOVERIES.md` L124).

---

## 2. The objects and the pointers (14.22 layout - [I], reproduced from upstream)

`create` makes **two** allocations in the same malloc type/zone `0xffffffff82aca850`:

```
name buffer   malloc(0x20)   <- 32 bytes, your name string copied in (up to 0x20)
object        malloc(0x18)   <- 24 bytes, the named-object record
```

Object record layout (24 bytes):

```
object + 0x00 : void*   name_buffer      <- kernel pointer to the 0x20 name buffer (set by the kernel)
object + 0x08 : u64     user_value       <- 8 bytes YOU control (create arg2 / args[1])
object + 0x10 : (id-table / internal)
```

The ID you get back is allocated from a **per-process id-table** reached through the thread/proc at
`*(*(td + 8) + 0xc48)`. The type/flags word is `create` arg3 masked `(& 0xffff) | 0x1000`.

Both frees in `delete` return memory to the same 32-byte zone, so each `delete` is **two 32-byte-zone
frees** (name buffer, then object).

---

## 3. How it works (from the decompilation - [I], not in this fork's corpus)

Source: Ghidra decompilation of the 14.22 kernel ELF - `sys_namedobj_create @ 0xffffffff80ceee40`,
`sys_namedobj_delete @ 0xffffffff80ceefc0` (`sys557_namedobj_create.c`, `sys558_namedobj_delete.c`).
**These addresses and decomp files are not committed in this fork** (see the fork note above); the
mechanism below is reproduced from upstream as inferred, unverified here.

### create (557)

1. If the name pointer (`args[0]`) is NULL -> `EINVAL (0x16)`.
2. `malloc(0x20, zone 0x82aca850, M_ZERO|WAITOK)` -> name buffer.
3. Copy the user name into it (`copyinstr`-style, length `0x20`). On failure, free and return.
4. `malloc(0x18, same zone)` -> object. Write `object[0] = name_buffer` and
   `object[1] = args[1]` (your 8 controlled bytes at `+0x08`).
5. Allocate an id-table slot and insert `(flags, object, name_buffer)`. On failure, free both ->
   `ENOMEM (0x23)`.
6. Store the new ID in the syscall return slot (`td + 0x408`) and return 0.

### delete (558)

1. Look the object up by ID in the per-proc id-table (`args[0]` = ID, flags `| 0x1000`).
   Not found -> `ESRCH (3)`.
2. Remove it from the id-table and unlock.
3. **`free(*object, zone)`** -> frees the pointer stored at `object + 0x00` (normally the name buffer).
4. `free(object, zone)` -> frees the object record.
5. Return 0.

The step-3 detail is the important one: `delete` frees **whatever pointer sits at `object + 0x00`**.
In normal use that is the kernel-set name-buffer pointer, so it is safe.

---

## 4. Why it matters, and the honest limits

**As a grooming tool (reported, usable now [R]):** you can deterministically shape the 32-byte malloc
zone - fill it with sprays (`create`), punch holes (`delete`), and re-fill (`create`) - with 8
attacker-controlled bytes per object. That is exactly the heap control a UAF/overlap exploit needs to
place controlled data into a freed victim slot. Sibling primitive: `evf_create/delete (538/539)` gives
the same alloc/free/reclaim in the **0x58-byte** evf zone (`zone 0x82e34220`), also reported on
14.00 [R] (`../findings/state/DISCOVERIES.md` L107-L109) - use it to groom the 0x58 class (which matches
the IPV6_RTHDR and AIO-entry sizes).

**Two forward leads (both [I], unproven):**

1. **namedobj delete as an arbitrary free.** `delete` does `free(*(object + 0x00))`. If the bytes at
   `object + 0x00` could be attacker-controlled - by overlapping a namedobj object with another
   controllable 32-byte-zone allocation - then `delete` would free an attacker-chosen kernel address.
   That requires a separate overlap/corruption primitive first; it is not demonstrated.
2. **Same-zone type confusion.** Spray namedobj objects over a freed 32-byte-zone victim struct that
   holds dereferenceable kernel pointers, so the kernel reads attacker bytes as a pointer. No suitable
   32-byte victim has been confirmed; this is a search lead.

**Hard limit on reliability:** the per-CPU UMA magazines are randomized per boot (SHA-1-keyed CSPRNG,
random-index pop), so **reclaim is probabilistic, not LIFO** (`../findings/state/DISCOVERIES.md` L243).
Spraying many objects raises the odds that one lands in the target slot, but no single create is
guaranteed to reclaim a specific freed slot.

**What this is NOT:** no kernel read, no kernel write, no controlled corruption, no jailbreak. It is a
reachable, reported heap-grooming primitive - a building block, not an exploit.

---

## 5. Quick reference

| Item | Value | Grade | Source |
|---|---|---|---|
| namedobj_create syscall | 557 (addr `0xffffffff80ceee40` [I], not in fork corpus) | [R] reachable on 14.00 | DISCOVERIES L95 |
| namedobj_delete syscall | 558 (addr `0xffffffff80ceefc0` [I], not in fork corpus) | [R] reachable on 14.00 | DISCOVERIES L96 |
| malloc zone / type | `0xffffffff82aca850` (not in fork corpus) | [I] 14.22 static (upstream) | sys557/sys558 decomp |
| name buffer size | `0x20` (32-byte zone) | [I] 14.22 static (upstream) | sys557 decomp |
| object size | `0x18` (32-byte zone) | [I] 14.22 static (upstream) | sys557 decomp |
| object+0x00 | name-buffer pointer (freed by delete) | [I] 14.22 static (upstream) | sys558 decomp |
| object+0x08 | 8 user-controlled bytes (create arg2) | [R] value / [I] offset | DISCOVERIES L95; sys557 decomp |
| id-table handle | `*(*(td+8)+0xc48)` | [I] 14.22 static (upstream) | sys557/sys558 decomp |
| create->delete->reclaim | ID 0x9F -> 0x209F (generation +0x20) | [R] on 14.00 | DISCOVERIES L96 |
| chain scale | 130 create + 130 delete, IDs 0x9F..0x120 | [R] on 14.00 | DISCOVERIES L124 |
| reclaim determinism | probabilistic (randomized UMA magazines) | [R] | DISCOVERIES L243 |
| sibling 0x58-zone spray | evf_create/delete 538/539, zone 0x82e34220 | [R] on 14.00 | DISCOVERIES L107-L109 |

*14.00 note: the create/delete/reclaim behavior is reported live on 14.00 (live UDP telemetry); the
zone address and struct offsets in this doc are 14.22 static values from upstream (not committed in
this fork), assumed to carry to 14.00 (the 14.00 kernel is still encrypted, so unverified there).*
