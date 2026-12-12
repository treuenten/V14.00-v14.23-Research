# AF_ROUTE RTA_AUTHOR KASLR leak — firing-recipe spec, pinned offline (2026-12-12)

This consolidates the AF_ROUTE RTM_GET over-read **firing recipe** into one
self-contained, offline-validated reference, and backs it with a committed gate
test. It does **not** change any exploit code: rebuilding the shipped
`kernel_kaslr_leak` to this recipe is a behaviour-changing, console-dependent
reconstruction, tracked as **D14** in `findings/EXPLOIT_CODE_REVIEW_2026-12-11.md`
and left documented-not-fixed. See also `findings/kernel/af_route_leak_status.md`
and the byte-by-byte verdict `findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md`.

## Why this file exists

The only executable checks of the firing recipe —
`tools/tests/verify_1400_api.js` and `tools/tests/echo_boundary.js` — fetch
sanechkin79's bytes **live** from the out-of-scope `ZigZagBoi1/PS5-14.10-Research`
repo (issue #357, comment `7612318378`) plus a Windows host log. Neither runs in
CI or from an offline session, so the recipe the console handoff's **Phase E**
depends on was unpinned in the offline gate. `tools/afroute_firing_recipe_crosscheck.py`
(+ its test) pins it with no network and no host files.

```
26/26 AF_ROUTE firing-recipe checks pass (request layout, over-read geometry, slide arithmetic, cross-build delta, per-boot A-E, provenance, doc-sync). Firing recipe: rtm_msglen=0x1f0, rtm_addrs=0x41, RTA_DST sa_len=0x58 @+0x98, RTA_AUTHOR sa_len=0xff @+0xf0; sites +0x110/+0x138/+0x170/+0x180.
```

## Firing vs non-firing request (the one field that matters)

| field | shipped `kernel_kaslr_leak` (non-firing) | firing recipe (MotoSquid `payload.probe25.js`) |
|---|---|---|
| `rtm_msglen` | 92-byte header | **0x1f0** (496) |
| `rtm_addrs` | `0x59` (DST\|GENMASK\|IFP\|AUTHOR) | **0x41** (DST\|AUTHOR) |
| RTA_DST | normal `sa_len=28` | **oversized `sa_len=0x58`** @+0x98, AF_INET, 127.0.0.1 |
| RTA_AUTHOR | present | `sa_len=0xff`, AF_INET6(28) @+0xf0 |

The **oversized DST `sa_len=0x58`** (88 bytes, far past a 16-byte `sockaddr_in`)
is what drives the copy past the request so the reply's AUTHOR region reflects
kernel-stack data. Without it the AUTHOR sockaddr is parsed by `rt_xaddrs` and
discarded — exactly the clean ~200-byte reply the fork's original live run saw
(`af_route_leak_status.md`). `rtm_version`=5 @+2, `rtm_type`=4 (RTM_GET) @+3,
`rtm_seq`=0x1234 @+20; 14 tagged markers `0x0000dead0000000N` at +0xf8..+0x167;
AUTHOR declared extent `0xf0+0xff = 0x1ef` fits the 496-byte message.

## Over-read geometry (reply, boot A, `recv → 0x1c8`)

- Reply `rtm_msglen=0x1c8`, version 5, type 4, **`rtm_addrs=0x47`** — the kernel
  rebuilt the route (adds GATEWAY|NETMASK) and reflected the AUTHOR bit:
  `0x47 == 0x41 | 0x02 | 0x04`.
- The request AUTHOR prefix is echoed from **+0xc8**. Two honest counts, both
  pinned: byte-granular, the echo is **28 bytes** (+0xc8..+0xe3) so kernel data
  begins at **+0xe4**; qword-aligned, the **+0xe0** qword is *mixed* (4 echoed
  bytes then 4 kernel bytes), so an aligned view reads the boundary at +0xe0.
- The four canonical leak sites **+0x110 / +0x138 / +0x170 / +0x180** are all
  8-aligned and inside the kernel-data region `[0xe4, 0x1c8)`.

## Slide arithmetic (the load-bearing claim)

Against MotoSquid's reference base `0x…80000000` + the reported boot-A slide
`0xc5d0000`, the four sites decode to implied RVAs `0x9e3db7 / 0x277d910 /
0x3b5c310 / 0xd08650`. The structure is a **read-only per-boot slide**:

- **Slide-independent inter-site deltas:** `+0x138−+0x110 = 0x1d99b59`,
  `+0x170−+0x138 = 0x13dea00`, `+0x180−+0x110 = 0x324899` — identical across all
  five reported boots (A–E).
- **low16 invariants:** `3db7 / d910 / c310 / 8650` at the four sites, on every
  boot and on both builds (every reported slide is `0x10000`-aligned, so low16 is
  slide-invariant by construction).
- **Uniform cross-build delta:** 14.10 (pid 217 ledger) − 14.00 (boot A) =
  `+0x46690000` at all four sites — same over-read, same sites, different slide.

(Note: MotoSquid computes against `0x…80000000`, not the kernel text base
`0x80210000`; the two differ by `0x210000`, which is why a site's RVA here is
`0x210000` above the same site measured from the text base. This file keeps the
reporter's base so its numbers match #357 verbatim.)

## Honest grade

- **14.00 boot A — grade S.** sanechkin79's boot-A **request + full reply** bytes
  are published on #357 and byte-verified offline (request + reply SHA-256
  recomputed and matched; all four canonical qwords, header, DST/AUTHOR layout,
  echo boundary). **Not [M]/PROVEN:** no local console capture exists in this tree.
- **Boots B–E, the "five cold boots" count, and all absolute slides — [R].**
  Reporter-asserted; B–E are table rows with **no reply hex** and only truncated,
  unrecomputable SHA-256s. What is checked for them is internal arithmetic only
  (slide → low16 + inter-site deltas reproduce).
- **14.10 — [M] on upstream's bench, not reproduced here.**
- It is a read-only per-boot **slide** leak with cross-check sites — **not** an
  absolute base (per-firmware RVAs are still needed), **not** kernel R/W, and
  **distinct from CVE-2026-3038** (the PF_ROUTE overflow).

## What a console run would upgrade — and what it would not

A fork console capture of this exact `0x1f0/0x41` layout would upgrade the 14.00
lane from S to **[M]** (and, repeated across real cold boots, settle the
five-boot and absolute-slide claims). It would **not**, by itself, turn the slide
into an absolute base — that needs per-firmware RVAs from a kernel image this
tree does not hold — and it is still a disclosure, not kernel R/W. Reconstructing
`kernel_kaslr_leak` to fire (request layout **and** reply-decode offset **and**
per-firmware RVAs) remains D14: a console-gated change, documented not applied.

## Assets

- `tools/afroute_firing_recipe_crosscheck.py` — offline validator (`--check`,
  `--report`); reconstructs the request from the field map (structural, not
  byte-identical — its SHA-256 is **not** the recipe's), asserts the geometry and
  all the arithmetic above, pins the two provenance SHA-256s, and cross-checks
  that the committed evidence files still carry every canonical literal.
- `tools/test_afroute_firing_recipe_crosscheck.py` — regression test (in the
  offline gate).
