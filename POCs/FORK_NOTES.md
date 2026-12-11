# Fork notes on the ported kernel-analysis and full-chain docs (2026-12-11)

`POCs/07`-`POCs/10`, `CHAIN.md`, `00-FULL-CHAINS-RANKED.md`, and `chain-01`..`chain-10`
were cherry-picked into this research fork from upstream commit `5cede185`
("docs(POCs): add kernel-bug analyses, full-chain candidates, ranked index"). The upstream
text is kept **verbatim** - this fork does not rewrite the authors' analysis. This file
records, with a dated note, where this fork's committed on-console evidence supersedes or
sharpens a framing in those documents. Every citation below was re-verified against the
committed files on import.

The documents already grade conservatively (every kernel stage is `[I]` static analysis, and
all of them state plainly that no kernel read/write and no jailbreak has been shown). These
notes do not change that bottom line; they correct several places where the imported framing is
either more optimistic than, or understates, what this fork has committed, and record (item 6) which
upstream bench files are deliberately left referenced-only rather than ported.

## 1. The IPMI "H5" race is tested-BLOCKED on retail 14.00/14.10 - not merely "untested"

Several ported documents (POC 07; `CHAIN.md` stage 7; `00-FULL-CHAINS-RANKED.md`; chains
05/07/08/09/10) describe the IPMI H5 trigger's reachability as *untested* ("the syscall may be
filtered pre-dispatch"; "conditional on an untested gate ... whether the IPMI syscall is even
reachable from the sandbox"). This fork's committed 2026-12-05 live-console testing is more
specific, and less optimistic:

- Syscall 622 **is** reachable from the sandbox. On retail 14.00, IPMI create (622/cmd 2)
  returns 0 and the kernel assigns client IDs; connect (0x400), disconnect (0x520) and destroy
  (cmd 3) all return defined values with no crash. The dispatcher is reached; the syscall is
  not filtered. (`findings/state/STATUS.md`, "SESSION 2026-12-05 ... CONFIRMED ON PS5 14.00"
  and the reachability matrix rows "IPMI create/destroy" / "IPMI connect";
  `findings/state/DISCOVERIES.md`, row "[REPORTED 2026-12-11] IPMI connect(0x400) does NOT
  block".)
- But the **race itself is blocked**: connect (0x400) does not enter `conn_wait` because the
  connection-block state bit 24 is unset; bit 24 is set only when an IPMI *server* connects to
  the client; server creation (cmd 0) is auth-gated (returns `0x4E` from a ucred check), so no
  server can be created from the WebKit sandbox. `conn_alloc_request` allocates the
  `ConnectRequest` but the handler returns immediately without sleeping - so the "wide race
  window = Thread A's entire sleep" that the H5 plan depends on never opens on 14.00.
  (`findings/state/STATUS.md`, "IPMI H5 RACE: BLOCKED".)
- More broadly, the 14.00/14.10 WebKit process is **single-threaded (threadless)** and
  `thr_new(455)` returns -1 in that context, so **all** race-based kernel exploits (IPMI H5,
  AIO 662, worker-hijack) are inapplicable there: there is no second thread to run the race.
  (`findings/state/DISCOVERIES.md`, row "ALL race-based kernel exploits (IPMI H5, AIO 662,
  worker-hijack) ... WebKit process is THREADLESS"; `findings/state/STATUS.md`, "All race
  exploits: dead (threadless WebKit process).")

Where a ported chain says "`thr_new` works on 14.00 bench", that traces to an earlier
bench/CLAUDE.md note (`findings/kernel/af_route_leak_status.md`); the later committed live-test
position above supersedes it. (`thr_create(430)` does work and runs a child ROP chain per
STATUS.md, but that is not the threaded race the H5 plan needs.) Separately, the 2026-12-05
IPMI payload used a wrong syscall-622 ABI (the result-pointer and command-block arguments were
swapped), so even H5 *reachability as written* was not established by that run
(`findings/state/DISCOVERIES.md`, the 14.22 `ipmimgr_call` ABI row). Net: treat the H5 trigger
as **tested and blocked on retail 14.00/14.10**, not as an open "untested" gate.

## 2. Worker-thread hijack is [REPORTED], and its only committed run failed

Several ported chains (`chain-01`, `chain-03`, `chain-04`, `chain-05`, `chain-06`, `chain-07`,
`chain-08`, `chain-09`) use a pre-sandbox Worker-stack hijack for concurrency and describe its
plant+wake methodology as "bench-proven" (they already caveat, correctly, that actually issuing
a syscall from the hijacked worker was never completed). This fork grades the hijack
**[REPORTED]**: the only committed raw Worker run failed (`KRW_WORKER no_libkernel_base`), and the
notes record no ROP chain executing through a Worker. (`README.md`, root, "[REPORTED] Worker-thread hijack for concurrency on 14.00".) Read
"bench-proven" as *reported in bench notes*, not a committed on-device success - and see item
1: the WebKit process is threadless, so this path is itself a race that does not start on
14.00/14.10.

## 3. Local 14.00 code-execution IS [PROVEN] (committed) - distinct from the external VERDICT 88

`CHAIN.md` and `00-FULL-CHAINS-RANKED.md` summarise the 14.00 end-to-end code-exec as
"externally reported". That is accurate for the external galberik `VERDICT 88`
returning-native-chain run (attributed to an external tester; see `POCs/06`). Separately, this
fork has a committed, **[PROVEN]** local 14.00 result: a ROP chain calling `getpid` with six
PID verdicts on 2026-12-07, with a committed raw log. (`README.md`, root, "[PROVEN] WebKit code
execution on retail 14.00"; `details/console-logs/beacons_20261207_192754.log`.) Do not read
"externally reported" as "no local 14.00 code-exec is proven".

## 4. POC 11 (namedobj heap-spray) ported later, with grade [M] -> [R] (2026-12-11, run 18)

`POCs/11-namedobj-heap-spray-primitive.md` was **not** part of the `5cede185` import above; it was
ported in the run-18 upstream sync (upstream advanced into the `7e4d0786` range). Unlike docs 07-10 it
is carried with two dated corrections, written into a fork banner at the top of the doc itself:

- **Grade `[M]` -> `[R]`.** Upstream's headline grades the create/delete/reclaim cycle `[M]`
  ("CONFIRMED on retail 14.00"). This fork's committed evidence for it is **live UDP beacon
  telemetry**, which the fork grades `[REPORTED]` (`findings/state/DISCOVERIES.md` **L95** create 557,
  **L96** delete 558 + the `0x9F -> 0x209F` reclaim, **L124** the 130+130 chain; sibling evf rows
  **L107-L109**; UMA-reliability caveat **L243**). Upstream's inline citations (L72/L73/L101/L84-86/L220)
  are upstream-relative line numbers and do not match this fork's `DISCOVERIES.md`; the ported doc uses
  the correct fork lines.
- **The 14.22 decomp layout is `[I]` and mostly not in this fork's corpus.** The cited function
  addresses (`0xffffffff80ceee40` / `0xffffffff80ceefc0`) are now corroborated by the ported
  `kernel-recon/symbols_named_14.22.csv` (`[I]` decomp symbols; **updated 2026-12-11** when
  `kernel-recon/` was ported from upstream `e7f02fe5`). The decomp C files (`sys557_namedobj_create.c`
  / `sys558_namedobj_delete.c`) and malloc zone (`0xffffffff82aca850`) are **still not committed here**
  - this fork holds no `sys55x` namedobj decomp, and `findings/state/HANDOFF_2026-12-05.md:107` records
  the source as living on an external `M:\PS5\V14.22\...` path. The §2-§5 field/zone layout is
  reproduced from upstream as inferred, unverified in this fork.

The bottom line is unchanged: namedobj is a reachable heap-grooming primitive, **not** kernel R/W, a
UAF, or controlled corruption, and its arbitrary-free / type-confusion leads are `[I]` unproven.

## 5. AF_ROUTE 14.00 firing is grade S (boot A byte-verified); "five boots / 37-of-37" is reporter-asserted (2026-12-11)

The ported chains, `00-FULL-CHAINS-RANKED.md`, and `CHAIN.md` carry upstream's framing that the
AF_ROUTE `RTA_AUTHOR` read-only over-read "fires on 14.00 ([R], five cold boots), re-verified in
PR #365 (five 14.00 boots, 37/37 asserts)." This fork's committed verdict is narrower, and it governs:

- The 14.00 `0x1f0/0x41` firing is **raw-byte-backed for one boot only (grade S)** - sanechkin79's
  boot-A request + reply bytes are published on issue #357 and were byte-verified offline here
  (`findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md`; `findings/state/DISCOVERIES.md` L60).
- **Boots B-E, the "five cold boots" claim, the absolute slides, and the 14.00 firmware attribution
  are reporter-asserted, not shown here**: B-E are a summary table with no reply hex, their SHA-256s
  are truncated and cannot be recomputed, and the host logs behind them are not in this tree. The
  `37/37` figure comes from `tools/tests/verify_1400_five.js` running against bytes this fork does
  not hold for B-E.
- So read the chains' "[R] five cold boots / PR #365 37/37 re-verified" as **boot A byte-backed (S)
  plus a reporter-asserted five-boot claim**, not as five independently reproduced boots. The
  direction is right - the over-read does fire read-only on 14.00, yielding a per-boot slide, not an
  absolute base and not kernel R/W - but the fork's confidence in the multi-boot count is lower than
  the ported wording implies. 14.10 is [M] on an external bench, not reproduced here.

## 6. Three upstream bench scripts are deliberately referenced-only, not ported (2026-12-11, run 19)

Upstream's `7e4d0786`-era bench commits added three Node analysis scripts that this fork discusses
in prose but does **not** carry as committed files:

- `tools/tests/afroute_diff.js` (upstream `20c53774`) - why a clean 200-byte reply vs a 456-byte
  over-read; referenced in `findings/SESSION_2026-12-01.md`.
- `tools/tests/kills_census.js` (upstream `c229fc15`) - recounts the 14.10 "kills" slots (207 -> ~23);
  referenced in `findings/SESSION_2026-12-01.md` (§ on the "202" premise), whose conclusion the fork
  already records.
- `tools/tests/verify_1400_five.js` (upstream `9d988470`) - the "five 14.00 boots, 37/37" verifier;
  already graded in item 5 above and in `findings/kernel/af_route_leak_status.md`.

They are left referenced-only for concrete, non-discretionary reasons, not as a backlog gap:

- **Not offline-portable.** All three hardcode the upstream author's machine path
  (`const ROOT = 'C:/Users/renat/Projects/PS5-14.10-Research'`) and read inputs via
  `git show upstream/master:<path>` from that clone.
- **Two make live network calls.** `afroute_diff.js` and `verify_1400_five.js` call
  `gh api repos/ZigZagBoi1/PS5-14.10-Research/issues/comments/<id>` to pull sanechkin79's posted
  hex at run time - a network fetch against a differently-named upstream repo. A script that fetches
  live GitHub data cannot enter this fork's offline-only verification suite
  (`tools/verify_offline.py`), and its output is third-party reported bytes, not a local capture.
- **`verify_1400_five.js` would re-assert the downgraded claim.** Its whole purpose is to mark the
  five-boot `37/37` set as mechanically verified; the fork's committed verdict (item 5;
  `findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md`) is that only boot A is byte-verified here
  (grade S) and boots B-E are reporter-asserted (truncated, unrecomputable SHA-256s; host logs absent
  from this tree). Carrying the script as if it validated all five would contradict that verdict.
- **`kills_census.js`'s inputs are present but the script is not portable, and its finding is already
  recorded.** The three joined files (`findings/SYSENT_PRESENCE_14_10.md`,
  `findings/ARG1_CLASSES_BSD_14_10.md`, `findings/ARG1_CLASSES_14_10.md`) do exist in this fork, but
  the script still reads them through the hardcoded clone path, and its "~a dozen unresolved slots,
  not 202" conclusion (and the method caveat) is already written up in
  `findings/SESSION_2026-12-01.md`. A clean offline Python re-implementation could be added later if
  a pinned 14.10-sysent consistency check is wanted; it was not built this run because the conclusion
  is already committed and nothing depends on a live recount.

Net: nothing is lost by not committing these files - the fork holds their referenced conclusions and,
for the AF_ROUTE lane, a stricter verdict. This item records the decision so a later sync does not
re-open it or port a network/Windows-pathed script into the offline tree.

---

Bottom line (shared with the ported documents): **no kernel read, no kernel write, no
controlled kernel corruption, and no jailbreak has been demonstrated on any firmware**
(`findings/PROGRESS_AUDIT.md`: every on-device kernel read/write verification check is 0).
These notes only record where this fork's committed evidence is more specific than the
imported framing.
