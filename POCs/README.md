# Proof-of-concept index - PS5 14.00 / 14.10

> **Fork note (2026-12-11):** This `POCs/` set was cherry-picked into this research fork from
> upstream (commits `ecdf0fa8`, `a791028b`, and `5cede185`). `5cede185` added the kernel-bug
> analyses (`07`-`10`), `CHAIN.md`, and the ranked full-chain candidates
> (`00-FULL-CHAINS-RANKED.md`, `chain-01`..`chain-10`), plus this index's kernel/chain sections.
> Before import every in-repo evidence path these documents cite was checked to exist in this
> fork, and the load-bearing graded claims were re-verified against the committed captures and
> decompilation they name. The upstream text is kept verbatim; where this fork's committed
> on-console evidence is more specific than the imported framing - the IPMI "H5" race is
> tested-**blocked** on retail 14.00/14.10, the Worker-stack hijack is `[REPORTED]` (its one
> committed run failed), and local 14.00 code-execution is `[PROVEN]` and distinct from the
> external `VERDICT 88` run - see [`FORK_NOTES.md`](FORK_NOTES.md). The content is the upstream
> author's.

Open, reproducible security research. Each document below records a **demonstrated stage** of the
WebKit → kernel chain: what it does, how it was produced, the exact evidence behind it, and - just
as importantly - what it does **not** establish. Nothing here claims arbitrary kernel read/write or a
working jailbreak; those are in active development and are not credited until their evidence gate is
met (`../findings/PROGRESS_AUDIT.md`).

## How to read these

Every claim carries a grade:

- **[M] measured** - observed on a retail console with a committed raw capture in this repo.
- **[R] reported** - a collaborator/external result, or an on-device result whose raw capture is not
  committed here.
- **[I] inferred** - reasoned from source/decompilation/analysis, not directly observed.

Grades are deliberately conservative: an uncommitted capture is `[R]`, not `[M]`, even where the
progress audit credits the milestone. Each POC cites in-repo evidence files by exact path.

## The POCs

| # | Stage | What it is |
|---|---|---|
| [01](01-fontface-uaf-heap-leak.md) | FontFace UAF → heap-pointer disclosure | `FontFaceSet::load()` UAF: a 192-byte ArrayBuffer reclaims the freed `CSSFontFace`; the engine writes two live heap pointers at +0x58/+0x68, readable from script. Cross-firmware (14.00/14.10). |
| [02](02-canvas-uaf-rw-primitive.md) | Canvas2D UAF → in-process R/W channel | CVE-2026-43720: bidirectional alias over Canvas2D numeric fields (WebProcess-side, not kernel). |
| [03](03-userland-rip-control.md) | Userland RIP control | On-device instruction-pointer redirect via forged-vtable dispatch; walk reproduced on a second retail board. |
| [04](04-native-exec-rop-syscalls.md) | Native execution + ROP syscalls | `thr_create`/`thr_new` real threads; child threads run BSD syscalls via `fn_addr` ROP; `fcall_with_rax`. |
| [05](05-kaslr-base-oracle.md) | Per-boot KASLR base oracle | Kernel image base + slide each boot via the page-fault-code oracle (presence, **not** a read). |
| [06](06-webkit-codeexec-14.00.md) | WebKit code-exec path on 14.00 | The 14.00 userland code-execution path (galberik-derived) and the confirmed 14.00 offsets. |

Stages 01-06 above are demonstrated userland/browser work. The documents below are **static analysis
of a decompiled 14.22 kernel dump - never run on a console** - and are graded `[I]` throughout. They
are included because mapping the kernel attack surface is real work; they are **not** demonstrations.

## Kernel-bug analysis (static, [I], never run on a console)

| # | Bug / mechanism | What it is |
|---|---|---|
| [07](07-ipmi-h5-double-free.md) | IPMI H5 double-free | disconnect-vs-connect race frees a `ConnectRequest` while a thread holds a stale pointer (syscall 622). The project's primary kernel-bug candidate; reachability untested, second free not established, dominant modeled outcome is a panic. |
| [08](08-aio-p9-2-submit-cmd-race.md) | AIO P9-2 error-path race | `aio_submit_cmd(669)` post-copyout teardown. Downgraded in-repo (2026-12-10) to static-only / unverified; the conservative reading is same-object cleanup, not a UAF. |
| [09](09-sysctl-oid-krw-delivery.md) | sysctl OID kind-flip | A kernel R/W **delivery** mechanism that needs a corruption primitive it does not have. |
| [10](10-jailbreak-endgame-ucred.md) | Jailbreak endgame | The ucred/rootvnode patch roadmap that begins "we have kernel read/write" - a capability the project has not achieved. |

## Heap-spray / grooming primitive (reported on 14.00, [R])

Distinct from the static-only docs 07-10: this one is reported working on a retail console, but it is a
heap-grooming building block, not a corruption primitive.

| # | Primitive | What it is |
|---|---|---|
| [11](11-namedobj-heap-spray-primitive.md) | namedobj heap-spray (557/558) | `namedobj_create/delete` give alloc/free/reclaim in the 32-byte malloc zone with 8 controlled bytes per object - reported working on retail 14.00 via live UDP telemetry (fork grade `[R]`, not upstream's `[M]`; see the fork note at the top of the doc). A heap-grooming building block; **not** kernel R/W, UAF, or corruption. The arbitrary-free and type-confusion leads from it are `[I]` unproven, and the 14.22 decomp layout it cites is not in this fork's corpus. |

## Full-chain candidates, ranked by honest odds

The ranked index [00-FULL-CHAINS-RANKED.md](00-FULL-CHAINS-RANKED.md) composes the primitives above into
ten candidate end-to-end chains (code-exec to jailbreak) and estimates, conservatively, the odds each
would actually reach a jailbreak. **None is a working jailbreak.** The best candidate is about 6 percent,
and that figure is conditional on an untested gate. [CHAIN.md](CHAIN.md) draws the single
demonstrated-vs-analysis dividing line across the whole chain. Read these as a ranked research agenda,
not a menu of working exploits.

## Chain status (honest)

Stages 01-06 are demonstrated browser/userland primitives and attack-surface measurements. They do
**not** yet compose into controlled kernel memory corruption. The kernel-bug docs (07-10) and the
full-chain candidates are **static analysis only**: nothing from the corruption stage onward has run
on a console. The chain is assembled in code but has **no on-device end-to-end run**, and every
on-device kernel-R/W check in the rubric is 0. What is missing is a kernel *read* at a known
address - not the base, which the stage-05 oracle already measures per boot (on 14.10). See
`../findings/PROGRESS_AUDIT.md` for the full weighted rubric.

## Independent confirmations and refutations

Reproduction by others is the strongest signal, so both confirmations and refutations are recorded:

- **FontFace UAF** - validated by two independent researchers (ng643, lunarshe11). [R]
- **Cross-firmware exploitability (14.00 + 14.10)** - issue #155. [R]
- **RIP-control walk** - reproduced on a second retail 14.10 board (issue #295). [R]
- **`physhm` write claim** - independently **refuted** (DEM9N101) and kept as a retraction, not
  removed. [R]

## Methodology

See [METHODOLOGY.md](METHODOLOGY.md): how probes are run on retail hardware, captured, graded, and
cross-checked, and how dead ends and retractions are handled.
