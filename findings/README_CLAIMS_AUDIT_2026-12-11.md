# README [PROVEN] claims vs committed raw evidence — audit 2026-12-11

The README grades its headline results **[PROVEN]** ("demonstrated on a real
console"). This audit checks each one against the **raw capture evidence that is
committed to this tree** (beacon logs and capture files under `details/`,
`evidence/` and `tools/browser_runner/beacon_logs/`), not against the
`findings/` docs that restate it. Every number in a claim is recounted from the
raw lines. It is offline and read-only.

**Method.** Each claim names the raw file(s) it rests on. A claim is
`CONFIRMED` only when the cited raw evidence is in the tree and matches every
number; `PARTIAL` when the evidence exists but a number, scope or firmware is
overstated; `REFUTED as [PROVEN]` when the raw capture the claim rests on is
**not** in the tree (the underlying result may still be real — it is simply not
backed by committed raw data, so it does not meet the README's own [PROVEN]
bar); `UNRESOLVED` when the committed files cannot settle it.

`tools/readme_claims_audit.py` reproduces the mechanical parts (presence/absence
of the evidence, and the recounts). This document carries the reasoning.

> **Scope and outcome.** This is an evidence-grading audit, not a claim that the
> underlying research is wrong: several [REPORTED] results may well be real, but
> their raw captures are not in this tree. Much of this material originates in
> the upstream repository. On 2026-12-11 the fork owner asked for the grades to
> be revised in this fork: the README now keeps [PROVEN] only for claims with
> committed raw beacons (worded to what they show) and moves the rest to
> [REPORTED]. Dated corrections were added to `findings/state/STATUS.md`,
> `findings/state/DISCOVERIES.md` and `findings/state/KRECON-14.10-RESULTS.md`.

## Summary

| # | README claim (abbrev.) | Verdict |
|---|---|---|
| 1 | WebKit code exec on retail 14.00, six getpid PIDs | CONFIRMED (window corrected 12-11) |
| A | Forged-vtable RIP control on 14.00 | PARTIAL |
| B | In-process arbitrary read on 14.00 (CSS style oracle) | PARTIAL |
| C | Real syscalls from the ROP chain on 14.00 (7 calls + UDP exfil) | REFUTED as [PROVEN] (getpid only) |
| D | Worker-thread hijack for concurrency on 14.00 | PARTIAL (control transfer only; docs) |
| E | KRECON on retail 14.10 (build string via ROP pivot) | PARTIAL |
| F | Deterministic ~4 KB heap reclaim at a known address on 14.00 | REFUTED as [PROVEN] |
| G | FontFace UAF foothold, 100% reclaim across 10 boots on 14.10 | PARTIAL |
| H | Working PS5 USB gadget enumerates a DualSense clone | REFUTED as [PROVEN] |

The common thread: the exploitation *primitives* that have committed raw beacons
(getpid from the chain, the FontFace 192 B reclaim with its two engine-written
pointers, the 8-slot style-oracle pointer reads, `/dev/hid`+`/dev/usbctl`
reachability) are real. What is overstated is (a) results whose raw captures
were never committed (claims C, F, the cited runs of A/E, the USB descriptor),
(b) counts and rates that the raw data contradicts (A, G) or that STATE.md
itself retracts (A's "~50%"), and (c) firmware attributions that rest on a
curator's header rather than a user-agent line (A, B, E, G, H).

---

## Claim 1 — WebKit code execution on retail 14.00 — CONFIRMED (window corrected)

Raw: `details/console-logs/beacons_20261207_192754.log`. The six `VERDICT`
PID lines (91, 92, 175, 79, 80, 157) run 19:32:10→20:03:40. Each pairs with a
same-minute `PIVOT_POST` whose `result` high dword equals the PID. 113 `BOOT`
attempts in that span; the only user agent is `PlayStation 5/14.00`. The fires
are real. The README originally said "one 15 minute window"; the true span is
~31 min (corrected 2026-12-11, commit in run 2). Confirmed with that fix.

## Supporting check O — the shipped offsets reproduce every live pivot — CONFIRMED

Each committed console log that reaches the pivot logs the WebKit module base
(`READER … module=`) and four absolute addresses (`ROUNDTRIP_GATE ap= slot2=
capture= pivot=`). Subtracting the base must give `wk_function_ap`,
`wk_function_slot2`, `wk_capture` and `wk_pivot` from
`exploit/firmware/offsets/14.00.js`. Across all committed logs, **320 gates**, each
under its own ASLR slide, match exactly, with **0 mismatches** (20 more could
not be paired with an unambiguous base because beacons arrive out of order).
This independently backs claim 1's pivot, and shows the shipped 14.00 offsets
are the ones that ran. (14.10 ships the same four values, so this check cannot
tell the two firmwares apart.)

## Claim A — Forged-vtable RIP control on 14.00 — PARTIAL

Raw: `details/p659_fw1400_weakhashset_decode_20261117.txt` — a curated excerpt
(L3: "Source: local host-beacon log"; the source log is not committed).

- **"six-part" plant:** not in raw data. L29 shows a two-field LAYFIX
  (`impl`/`client`); the file header (L25) calls it a "two-layer plant".
- **"16 clean controlled returns":** the tree has **one** `R2-RIP2-AFTER` line.
  The "16" is L34, a comment (`# 16 R2-RIP2-AFTER beacons total in the source
  log.`), not data.
- **"~8% → ~50%":** no raw data. STATE.md itself retracts the 50%
  (L258: "the banked rate is 22/100 recent boots (10/50 latest), not '~50%'").
- **Scope:** the planted slot was a *real* CSSFontFaceSet client-vtable function
  pointer, not an attacker-chosen target; fake data-page vtables with libc
  gadgets failed, likely CFI (STATE.md). An `AFTER` beacon alone does not prove
  the call went through the planted vtable: the 14.10 p693 poison control fired
  `RIP2-AFTER` with all 16 slots poisoned
  (`tools/browser_runner/beacon_logs/beacons_534e0534-...log`; `findings/SESSION_2026-11-18.md`).

Verdict: a control-flow transfer on 14.00 is backed by one committed beacon; the
six-part/16/8%/50% figures are not, and "RIP control" overstates a planted real
pointer.

## Claim B — In-process arbitrary read on 14.00 via the CSS style oracle — PARTIAL

Raw: `details/p818_fw1400_boundary_scan_20261118.txt` (curated; "Source:
host-beacons.log"). 24 `P817-VT-ENTRY` lines, 8 slots across 3 ASLR slides, with
identical `dist=` offsets across slides — i.e. live per-boot pointers read at a
stable offset through `forgeRead`/`readStyle` in
`probes/phase13_webkit/p817-magic-base-discovery.html`. The *read* is real.

Overstated: **"arbitrary"** — libc `.text` is unreadable through style-read
(STATE.md), and the GOT-transfer attempt faulted
(`details/p973_fw1400_got_transfer_20261118.txt`: `# No DG-RD-i1`). The read
reaches mapped, readable regions only. **Firmware** is attributed by the
curator header, not a user-agent. The **`.data.rel.ro`** label conflicts with
the repo's own `.rodata` note (`details/p818_fw1400_rva_20261118.md`).

## Claim C — Real syscalls from the ROP chain on 14.00 — REFUTED as [PROVEN] (getpid only)

The README lists seven calls "all driven from the chain", with mmap(PROT_RWX)
"RWX WORKS! NO W^X" and sendto "confirmed by actual UDP exfil data".

Committed raw data (all `details/console-logs/`) shows **getpid from the chain**
(PID verdicts, claim 1) and nothing else of the seven:
- No `shm_open`, `SHM_ANON`, `nanosleep`, or the returns `0x200CA0000` /
  `0x200C9C000` appear in any console log. `0x200C9C000` appears only as an old
  vmmap region start in a Nov-9 Lua dump.
- Every `POC` line on 2026-12-07 is `ret=0x0`; `POC` reports only the first call
  after getpid (`exploit/native/boot.js`), and 9 runs that day ended in
  `POC_ERR` (`POC_CALL` or `write outside stage arena`).
- **No UDP/pcap/exfil capture exists** in the tree or git history;
  `exploit/host/udp_analyzer.py` is only the receiver.
- mmap(PROT_RWX): no return is logged, and nothing shows code executing from
  such a page. "NO W^X" conflicts with `findings/EXPLOIT_CHAIN_DESIGN.md` and
  `findings/PROGRESS_AUDIT.md`, which state W^X is enforced.
- Notification: one chain-driven `notify = 0x1` exists, but on **2026-11-30**
  (`beacons_20261130_221251.log:291`), a log with no firmware line, and a return
  of 1 does not prove a notification displayed.

Verdict: the headline (seven real syscalls + UDP exfil on 14.00) is not backed
by committed raw data; only getpid-from-chain is. Grade overstated.

## Claim D — Worker-thread hijack for concurrency on 14.00 — PARTIAL (docs only)

The only committed raw worker run is failures:
`beacons_20261204_185302.log` — `KRW_WORKER no_libkernel_base`, `KRW_PHASE
6_workers` ×10, `KRW_DONE …|wrk=?`. The cited bench probes (p1159/p1164/p1219–28)
have no raw files. STATE.md documents a control transfer by crash-discrimination
(own return address survives 5/5, bad address crashes 5/5) but also "0 FIRE … the
FIRST gadget FAULTS", and `findings/kernel/worker_hijack_plan.md` says it "needs
porting to galberik chain". "Run a ROP chain" and "concurrency" are overstated:
no chain is recorded as executing via a Worker.

## Claim E — KRECON on retail 14.10 — PARTIAL

The build string `r230171/releases/14.10 Sep 28 2026 02:18:33` is **genuine
14.10 data**, but committed raw evidence shows it read via the ordinary
`kern.version` sysctl (CTL_KERN/KERN_VERSION, MIB {1,4}) on the **Lua** entry in
October, e.g. `details/phase1_identity_layout/04_kernel_surface_20261015_185213.txt:41`
(header `fw: 14.10`), plus five more October Lua captures. That is an
unprivileged uname-class sysctl, not a kernel-memory read.

The cited ROP-pivot run (KRECON-14.10-RESULTS.md: 2026-11-29 20:06, pid 115) has
**no committed beacon** — the earliest console log is 2026-11-30. The one
committed ROP-pivot KRECON run errored on every probe:
`beacons_20261130_192516.log:3662-3675` — `kaslr_err/dmem_err/uid_err/pid_err =
NATIVE_RETURN_ADDRESS`, and that run read only `kern.ostype` = "FreeBSD", never
`kern.version`.

Verdict: build string real and 14.10; "read straight out of kernel memory
through the ROP pivot, zero kernel R/W" overstates an ordinary sysctl, and the
ROP-pivot run that would support it is not committed (and the one that is,
failed).

## Claim F — Deterministic ~4 KB heap reclaim at a known address on 14.00 — REFUTED as [PROVEN]

The only source is `findings/state/STATE.md:129-144,191-192` (p948, 2026-11-17,
M=0x10009fb000, 4096 B `Vector<UnicodeRange>` reclaimed by 128×Uint8Array(4096)).
No raw p948 capture exists: the reclaim markers (`DETM-RECLAIM`,
`RECLAIM-OK-idx4`) are absent from the tree (the one incidental `9fb000` match is
a byte substring in a binary memory dump). The browser_runner logs cover
10-26→11-09 and console-logs start 11-30, so 11-17 is uncaptured.
`findings/ISSUE_305_284_VERIFICATION_CHECKLIST_2026-12-01.md:25` itself leaves
"reclaim success rate" open. "Deterministic" rests on prose with no run count.

## Claim G — FontFace UAF foothold, 100% reclaim across 10 boots on 14.10 — PARTIAL

**Confirmed** from raw (`tools/browser_runner/beacon_logs/beacons_20261103_174125.log`,
mirrored `details/phase13_webkit/p588d_v8b_engine_write_map_20261103.txt`): a
192-byte ArrayBuffer reclaims the freed object and the engine writes two live
heap pointers, read back at **+0x58** (`Q58=`) and **+0x68** (`Q68=`). Capture
headers say 14.10.

**Overstated:** "100%" — that log is 4/12 reclaim starts, and
`beacons_20261104_051128.log:33` records a `P2:NO-HIT` second spray. The best run
(`beacons_20261104_113237.log`, 18/18) is explicitly **one** warm session
("Cold boot test: NOT YET DONE"). **"across 10 boots"** has no committed
boot-count log; the phrase traces to an external bench report (cobrajet302gt,
issue #155) about *address determinism*, not reclaim rate, added to the README in
commit 1796c53. The specific values the chain cites (`+0x58=0x10008d8920` etc.)
are only in `findings/` docs; `PROBE_INDEX.md:310` says "no result capture was
saved" for p563.

## Claim H — Working PS5 USB gadget enumerates a DualSense clone — REFUTED as [PROVEN]

No committed evidence: the 289-byte HID report descriptor file is absent from the
tree and all git history; the named tools (`tools/hid_oob_configfs.py`,
`ds_ffs_pi.py`, `hw/deck_hid_gadget.sh`) and the `hw/` directory do not exist;
there is no dmesg/UDC/gadget log and no enumeration screenshot. The only source,
`findings/state/STATE.md:4361-4383`, itself says the clone "ENUMERATES but is NOT
scePad-exposed" (`scePadOpen → 0x809B0003`). The byte length cannot be checked.

**Sibling claim** ("/dev/hid and /dev/usbctl reachable from the WebKit sandbox on
14.10"): reachability **is** in raw data
(`beacons_20261130_192516.log:5370,5375` — `REACHABLE /dev/usbctl → fd 27`,
`/dev/hid → fd 18`, 8×0 each). But the log records no firmware, and
`STATUS.md:556-600` frames the same harness as **14.00** (dated 12-01 vs the raw
log's 11-30). The README also tags this bullet [ANALYSIS] while writing
"confirmed". Verdict on the sibling: PARTIAL (reachable confirmed; "14.10"
unsupported).

---

*Prepared offline on 2026-12-11 by the fork's autonomous research runs. Every
raw citation above was re-checked by hand against the committed file. See
`tools/readme_claims_audit.py --check` for the mechanical half.*
