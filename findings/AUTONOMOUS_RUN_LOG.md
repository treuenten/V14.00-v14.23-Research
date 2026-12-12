# Autonomous run log (fork: treuenten/V14.00-v14.23-Research)

Offline-only work done by scheduled hourly runs while the fork owner is away.
Everything here is on branch `claude/quirky-hamilton-si5hh5` of the fork and
has **not** been sent upstream; the owner reviews and approves before anything
goes to ZigZagBoi1/V14.00-v14.23-Research. No console contact, no probes run,
no new captures: every change is documentation, tooling or code reading.

## 2026-12-11, run 0 (manual, before the schedule started)

- `f8a5797`: added `tools/scrub_check.py` (IP/MAC/email/secret leak guard,
  21 tests, whole-tree check in the offline suite), a scrub checklist in
  `CONTRIBUTING.md` replacing the README's pointer to the gitignored
  `CLAUDE.md`, and fixed four dead relative links.

## 2026-12-11, run 1 (`206b1c3`)

- Repointed the "See CLAUDE.md for the workflow" header in all 19 shipped
  `exploit/` source files to `CONTRIBUTING.md` (CLAUDE.md is gitignored, so the
  public tree never contains it). Historical findings that quote what CLAUDE.md
  said at the time were left as written: they are a record, not a pointer.
- Refreshed `TODO.md` status text only: header and footer were dated 12-05,
  quoted a 75/100 score (now 90/100, `findings/PROGRESS_AUDIT.md`), and still
  listed the image-base A/B question as a blocker although its own first item
  closed it on 2026-12-09 (hypothesis C). No task was opened, closed or regraded.
- Offline suite: 545 tests OK (8 skipped); scrub check clean.

## 2026-12-11, run 2 (`3c1ecdc`)

- Merged three new upstream commits (#358, #360, #361) into the branch. No
  conflicts; the scrub check stays clean on the new files.
- Checked the README "What is in this drop" counts against the tree. The probe,
  decompilation (417 = 145 ioctl + 130 IPMI + 70 syscall), capture (5,927) and
  kernel-doc (52) numbers hold. The "402 HTML" count includes one symlink
  (`p809fwd.html`). `probes/INDEX.md`'s per-directory table left out the 8 Lua
  probes in the `probes/` root, so its rows summed to 4,035 against its own
  4,043 total; added a row.
- **Claim correction [M].** README and `findings/state/STATUS.md` said the 14.00
  chain "fired six separate times in one 15 minute window". The raw log
  `details/console-logs/beacons_20261207_192754.log` puts the six PID verdicts
  (91, 92, 175, 79, 80, 157) between 19:32:10 and 20:03:40: about 31 minutes,
  out of 113 attempts. The fires are real: every one has a same-minute
  `PIVOT_POST` result equal to the PID, and the log's user agent is 14.00. Only
  the window was overstated. README now states the span and attempt count and
  links the raw log; STATUS.md keeps its original line with a dated correction
  under it.
- Offline suite: 545 tests OK (8 skipped); scrub check clean.

## 2026-12-11, run 3 (`d29734d`)

Big task (John asked for longer runs): audited the README's [PROVEN] claims
against the *committed* raw captures, using four parallel search agents whose
every citation I re-checked by hand. Also set the hourly task to run multi-hour
backlog projects, not one-off fixes.

- New `tools/readme_claims_audit.py` (+ `test_readme_claims_audit.py`, 12 tests,
  wired into the offline suite) and `findings/README_CLAIMS_AUDIT_2026-12-11.md`.
  `--check` exits 1 if a pinned verdict drifts.
- Verdicts: claim 1 CONFIRMED (window already fixed); C REFUTED-as-[PROVEN]
  (only getpid from the chain is in the raw logs; no shm_open/nanosleep/mmap
  returns, no UDP exfil capture); E PARTIAL (build string is a Lua kern.version
  sysctl read, not the ROP pivot; the one committed pivot KRECON run errored);
  F REFUTED-as-[PROVEN] (no raw p948 reclaim capture); G PARTIAL (192 B reclaim
  and +0x58/+0x68 writes real, but "100%"/"10 boots" overstated); H
  REFUTED-as-[PROVEN] (no USB descriptor/enumeration evidence); A/B PARTIAL
  (hand-audited: curated excerpts, counts/firmware overstated).
- **No [PROVEN] tag changed.** README got a dated pointer to the audit;
  STATUS.md kept its claim-C block with a dated correction above it. Re-grading
  the headline claims is left for John — flagged by push notification.
- Fixed a real bug in `exploit/native/boot.js`: the optional
  `wk_load_rax_rdi_ret` gadget was read with a truthiness test, but `impl` is a
  Proxy that throws on any missing key, so `boot()` threw on 13.60/14.10 (only
  14.00 defines the gadget). Now probes with `in`. Verified with a Node repro.
- Probe hygiene (P4, done): all 3,544 Lua probes compile under Lua 5.1 (`lupa`),
  and all 500 JS/HTML inline scripts pass `node --check`. No failures.
- Offline suite: 557 tests OK; scrub clean.

### For John — decision needed (resolved in run 4)

John's answers (2026-12-11): (1) downgrade the grades in the fork and validate
what can be validated here; (2) leave `findings/dumps_13.60/` alone. It is not
a leftover: 24 tools/tests (including the tier 1-3 audits in the offline suite)
read it and 137 docs cite it, so deleting it would break CI.

## 2026-12-11, run 4 (`fa79b92`)

- **README grades revised** per John. [PROVEN] kept only with committed raw
  beacons: 14.00 code exec (getpid via ROP), the 14.10 FontFace 192 B reclaim
  (rate stated honestly: 4/12 and 18/18 in one warm session), the style-oracle
  pointer read (readable regions only), and `/dev/hid` + `/dev/usbctl` opening
  from WebKit (8/8 each). Moved to [REPORTED], each with a one-line reason: the
  planted-vtable return and its counts, syscalls beyond getpid, KRECON via the
  pivot, the Worker hijack, the ~4 KB reclaim, and the USB gadget.
- Validated by hand everything the agents had reported for claims A, B and D,
  plus the new numbers in the README wording (18/18 warm, 8/8 opens, PID 85's
  `POC_ERR POC_CALL`).
- New supporting check O: 320 live pivot gates reproduce the shipped 14.00
  offsets exactly, 0 mismatches. Strongest independent evidence in the repo
  that the 14.00 chain ran as shipped.
- Dated corrections in STATUS.md (plans A/B), KRECON-14.10-RESULTS.md, and
  DISCOVERIES.md. DISCOVERIES.md tells readers its rows are proven and must not
  be re-investigated, yet 22 rows rest on "live UDP" data with no committed
  capture. Added a dated exception and tagged the three claim-C rows.
- Left as-is: `TWITTER_POST.md` / `DISCORD_POST.md` are the upstream author's
  own first-person launch posts (the tweet still says forged-vtable RIP control
  is PROVEN). Not rewritten.
- Caught and fixed a Python 3.12-only nested f-string before it reached CI
  (CI runs 3.10/3.11); the suite now verified on 3.11 and compiled on 3.10.

## 2026-12-11, run 5 (`1c20f11`)

- **P2 part 1 done: DISCOVERIES.md runtime rows graded.** All 88 rows whose
  source is a console result now start with a dated grade: PROVEN 8, PARTIAL 12,
  CONTRADICTED 1, REPORTED 67. New `tools/discoveries_audit.py` (+ 13 tests,
  in `verify_offline`) pins each grade to the raw beacon lines and fails on a
  retag or on a new runtime row without an audit entry. Write-up:
  `findings/DISCOVERIES_AUDIT_2026-12-11.md`.
- Why so many REPORTED: from 12-04 on, results came back by UDP or console
  notification and neither was committed. The beacons only show each fire
  happened (`POC ret=0x0`, PID verdicts).
- **Contradicted:** the "swap early_string/early_dash improves hit rate" row.
  All 82 swapped-order boots in the Dec 1-7 logs ended without a PID verdict;
  all 228 PID verdicts came from the original order. The 400-pair "WINNER at
  342/344" row is an artifact of calibration (WINNER moves with it), and no
  400-pair boot reached a PID.
- Best backed: the route-socket rows (fd 16, 892-byte write, 272-byte reply
  with version 5 / type 4 / addrs 0x37 in the dumped words). One number is off:
  the rt_msghdr row says 496 after the fix, the log shows 380 (0x17c).
- Five row-vs-row contradictions listed in the write-up for the owner
  (EVF race vs fd-16 bug, the two RWX rows, the two MAP_FIXED rows, thr_create
  vs threadless, collab KASLR leak vs no-AUTHOR replies).
- Careful: the 12-04 route-reply HEXDUMP words include the console's link-layer
  address after the interface name. Already public upstream; the audit doc does
  not quote it.

- Later in run 5 (`138b7df`, `5ed1e88`):
  - `JAILBREAK_CHAIN_14_10.md`: all nine probe counts it quotes (50g-50x
    msfilter captures) match the committed files; pinned by
    `tools/test_jailbreak_chain_numbers.py`.
  - `STATE.md`: dated note on the 11-16 "WORKING NOW" headline, pointing to the
    file's own later corrections (22/100 rate; libkernel base never valid) and
    the README's [REPORTED] grade.
  - `PS5-FW-14.10-Jailbreak-Status-Report.md` is an Oct 16 survey of public
    scene sources, not a record of this repo's console results; nothing to
    check against captures. Left unchanged.
  - P3 key-set check: every unguarded `impl.X` read is defined for 13.60,
    14.00 and 14.10; only `wk_load_rax_rdi_ret` is firmware-specific, and it is
    guarded.
  - Bug fixed in `boot.js`: the POC batch check queued calls one at a time, so
    calls before a rejected one still ran after `POC_ERR`, and it accepted
    address 0 (the missing load gadget on 13.60/14.10). Now the whole plan is
    checked first. Node repro in `tools/test_poc_batch_validation.py`. This
    also means PID 85 may have run part of its plan after its logged error;
    the DISCOVERIES audit says so.
  - A safety check stopped a later step of the exploit-code review mid-run.

## 2026-12-11, run 6 (`83a4381`)

- **Exploit-code review resumed** (John: "keep going with the code"). Full
  read of the WebKit→native chain's critical small files; write-up in
  `findings/EXPLOIT_CODE_REVIEW_2026-12-11.md`.
- **Second bug fixed — `exploit/native/rop.js`** (`83a4381`): the
  `ROP_TOO_LONG` guard was only in `mount_pivot`, which runs after the chain is
  emitted. A 320-call Node repro wrote 640 words at/past `RESULT_OFF` before the
  guard fired. Moved the guard into `emit` (both `build_call_sequence` and
  `build_call_chain`); valid chains unchanged. Test:
  `tools/test_rop_chain_bounds.py`.
- Checked consistent, no change: stage layout (chain/results/heap regions and
  the `stage_offset` guard), all `impl.X` keys defined per firmware, IPv6
  pktopts offsets vs DISCOVERIES, `write64`/`read64` number handling, the
  `read_memory` primitive.
- Not done: line-by-line read of `kernel.js` (~3680 lines, mostly [REPORTED]
  kernel R/W whose offsets/ABIs need a console run to confirm). No clear static
  bug seen in the spots sampled.

## 2026-12-11, run 7 (`06cf399`, `b89dc3c`)

- **Merged upstream** (`06cf399`): upstream commit `2d89de2` removed
  `TWITTER_POST.md`, `DISCORD_POST.md` and the README "Support"/PayPal section.
  Merged into the branch per the standing rule (merge, never rebase). So the
  posts John asked us to leave alone are now gone by upstream's own decision,
  not ours; no claim grading touched, both audits still pass.
- **P5 done: kernel docs' function addresses cross-checked** against
  `kernel-14.22-function-names.tsv` (`b89dc3c`). New
  `tools/kernel_symbol_crosscheck.py` resolves every `func_`/`sub_` reference in
  `findings/kernel` + `findings/state` (42 across 58 docs) against the 25,150-row
  table; all are exact function entries. Write-up:
  `findings/KERNEL_SYMBOL_CROSSCHECK_2026-12-11.md`. Highlights:
  - Corroborated: the two "returns 0 hardcoded" gates are named
    `return_zero_stub_second` / `stub_return_zero_5`; `sub_80811680` is
    `ctx_flag_test_bit62`; `sub_80812030` is `sys_is_devmode_enabled`;
    jitshm cred check is `proc_has_cap_bit_5e_or_vnode_check`.
  - **Disagreement for the author:** `func_0xffffffff80991c10` — a doc calls it
    "the 64-bit fetch-from-user routine", the table says `fd_get_file_wrapper`.
    The decompiled frame-walk using it should be re-checked.
  - **Not backed by this table:** the debug-menu sysctl handler address
    `0xeb8930` and `dce_close` `0x8a1c90` are not function entries here.
- Exploit-code review is unpaused (John said keep going); the deep `kernel.js`
  read is the remaining P3b item.

## 2026-12-11, run 8 (`d563cf0`)

- **Third bug fixed — `exploit/native/kprobe.js`** (`d563cf0`): `KP_SYS` mapped
  `socketpair` to 127, which is `setregid` in the committed sysent table, so the
  MSG_PEEK SCM_RIGHTS probe's first call (`socketpair`) was wrong. `kernel.js`
  and `core.js` already use 135. Fixed to 135.
- New `tools/test_exploit_syscall_numbers.py` parses every `SYS*` table in
  `exploit/` and checks each `name: number` against
  `findings/sysent-names-13.60.csv` (comment lines stripped, short aliases like
  `pipe`→`compat10.pipe`, `sysctl`→`__sysctl`, `ipmi`→`ipmimgr_call` allowed),
  and that a name maps to one number across files. The old 127 fails it
  (verified by stashing the fix). The other four tables (core.js SYSCALL,
  kernel.js SYS, krecon.js KR_SYS, kprobe.js KP_SYS) are otherwise correct.

### Next candidates

- P3b: careful read of `kernel.js` (~3680 lines) and `arw.js` calibration/ABI;
  clear static bugs only, each with a Node repro + test, document the rest.
- P6 (maintainer): `AGENT_PROMPT.md` / `AI_HANDOFF_PROMPT.md` still send agents
  to the gitignored CLAUDE.md for dead ends and the probe template, and
  AI_HANDOFF names an old repo URL. Propose pointing to `findings/DEAD_ENDS.md`
  and `CONTRIBUTING.md#writing-probes`; do not rewrite.
- P7: repo-hygiene link/stale-header sweep of findings/ docs.

## 2026-12-11, run 9 (`c0489dc`)

- **Fourth bug fixed — `exploit/native/kernel.js` IPV6_RTHDR optlen** (`c0489dc`):
  two `setsockopt(IPV6_RTHDR)` sites passed an `optlen` 8 bytes larger than their
  `ip6r_len` header byte encodes. The decompiled `ip6_setpktopt` (case `0x33`)
  rejects any `optlen != ip6r_len*8 + 8` with `EINVAL` before installing the
  option, so both calls were dead on firmware that enforces this check:
  - `kernel_aio_race` spray (line ~1819): `ip6r_len=14` needs `0x78`, passed
    `0x80`. Lowered malloc/loop/len `0x80`→`0x78`; `0x78` still lands in the
    128-byte malloc class, so the spray grooming is unchanged.
  - `kernel_setup_ipv6_kread` setup (line ~2044): `ip6r_len=30` needs `0xF8`,
    passed `0x100`. Lowered to `0xF8`; `0xF8`/`0x100` share the 256-byte malloc
    class, so the pktopts alias target is unchanged.
  - The segment-count bytes (`ip6r_len/2`) already matched at both sites; the
    kwrite path already used the correct `0xF8`. Only the two `optlen` args and
    their stale comments were wrong.
- New `tools/test_ipv6_rthdr_optlen.py`: static test pairing each `IPV6_RTHDR`
  `setsockopt` with its nearest preceding `write8(buf+1, ip6r_len)` and asserting
  `optlen == ip6r_len*8 + 8`, `ip6r_len` even and nonzero; also asserts the
  decomp still states the rule and that the three in-tree pairs
  `(0x78,14)`/`(0xF8,30)`/`(0x58,10)` are present. The old `0x80`/`0x100` values
  fail it. Registered in `verify_offline.py` + `test_offline_verification.py`.
- Verified against decomp (`details/kernel-decomp/decomp/ip6_setpktopt.c`) and a
  throwaway Node model of the validation; offline only, no console run.

### Still open

- P3b: finish the `kernel.js` read (IPMI/AIO/EVF/KASLR paths, pipe primitives)
  and `arw.js` calibration/ABI; clear static bugs only.
- P6/P7 as in run 8.

## 2026-12-11, run 10 (review doc)

- **`arw.js` primitive read** (no code change). Read the WebKit ARW
  (`exploit/webkit/arw.js`, 1581 lines), focusing on the self-contained,
  offline-testable parts: the bit/byte helpers and the paired packer/verifier
  routines. `float64_from_bits`/`put64`/`read_qword`/`ptr_at` are correct LE
  packing with the documented >2^53 `Number` caveat. `pack_read_graph` agrees
  field-for-field with `exact_packed_graph` (nodes A/C/V/B, non-overlapping
  bytes 80–155), and `split_tail_dash` agrees with `exact_split_tail` and
  round-trips through `float64_bits` before use. No clear static bug; the
  reverse-engineered JSC offsets stay `[REPORTED]` (need a console capture).
  Recorded in `findings/EXPLOIT_CODE_REVIEW_2026-12-11.md`.
- This closes the P3b primitive-layer read (`kernel.js` + `arw.js`). The
  remaining exploit-review surface (`boot.js`/`payload.js`/`rop.js`/`core.js`
  already done in runs 5–7) has no outstanding clear static bug.

## 2026-12-11, run 11 (`9aa8ce8`)

- **P7 repo-hygiene — broken-link sweep.** New `tools/link_audit.py` resolves
  every path-like intra-repo Markdown link (1105 across 730 `.md` files) against
  the working tree. It found exactly one dead target: `tools/pup14/README.md`
  linked the private, uncommitted `PS5_1410_RESEARCH_LAN_SDK.elf` as a
  repo-relative path. Unlinked it to a plain code-span path (matching the
  artifact list below it) and noted it is not committed.
- The audit skips fenced/inline code and rejects targets with code punctuation,
  so C++/JS snippets in prose (`vector<Client&>`, `arr[42,fl]`, …) are not
  mistaken for links — zero false positives on the tree. `tools/test_link_audit.py`
  pins the tree to zero broken links and proves detection on a synthetic tree;
  registered in `verify_offline.py` + `test_offline_verification.py` (now 615
  offline tests, green on 3.13 + 3.11).

### Still open

- P6 (maintainer): `AGENT_PROMPT.md` / `AI_HANDOFF_PROMPT.md` point agents to the
  gitignored `CLAUDE.md` and (AI_HANDOFF) an old repo URL. Propose repointing to
  `findings/DEAD_ENDS.md` and `CONTRIBUTING.md`; minimal edit, do not rewrite.

## 2026-12-11, run 12 (`3743b23`)

- **P6 maintainer hygiene — handoff prompts.** `AGENT_PROMPT.md` and
  `AI_HANDOFF_PROMPT.md` told agents to read the gitignored `CLAUDE.md` for the
  dead-ends list and probe template, but a fresh clone (both say "clone it
  first") never has it. Repointed those references to the committed
  `findings/DEAD_ENDS.md` (the moved dead-ends list, 237 entries) and
  `CONTRIBUTING.md` ("Writing Probes"), and corrected the stale repo name
  (`ps5-14.10-research` → `V14.00-v14.23-Research`, same owner). Dated note on
  each file; content otherwise unchanged. These are plain-text refs, so the new
  link audit does not catch them — found by manual review.

### Backlog status

- P3b (exploit-code primitive review), P6 (handoff prompts) and P7 (broken-link
  audit) are now closed. The exploit-review series found and fixed four clear
  static bugs (runs 5–9) and left the console-dependent items documented.
- Remaining candidates are all console-gated or maintainer-preference calls
  (e.g. the IPMI syscall-622 argument order, the 14.00-vs-14.22 offset
  assumptions) — nothing further is safely actionable offline without John's
  direction.

## 2026-12-11, run 13 — UPSTREAM FORCE-PUSH: merge held for John's decision

**Blocking decision needed; no merge performed.** On this hourly run's upstream
sync, `upstream/master` had a FORCED update (`2d89de2f` → `0c485dee`). The new
upstream history shares **no common ancestor** with this branch
(`git merge-base HEAD upstream/master` exits non-zero; `2d89de2`, which an
earlier run merged, is an ancestor of HEAD but not of the new `upstream/master`).
So the trigger's "merge new upstream commits (merge, never rebase/force-push)"
step cannot be done as a normal merge — only an `--allow-unrelated-histories`
merge, which would conflict across every file that differs.

Divergence is content-light despite the graph (same top-level layout, 63 paths
differ): 41 modified, 20 only on this branch, 2 only upstream.
- **20 only on this branch**: this session's + earlier runs' fork tooling and
  docs — `AUTONOMOUS_RUN_LOG.md`, the audit tools (`discoveries_audit.py`,
  `readme_claims_audit.py`, `kernel_symbol_crosscheck.py`, `link_audit.py`,
  `scrub_check.py`) and their tests, the review/audit write-ups. These are the
  gate tools the trigger itself requires. Additive; keep.
- **2 only upstream**: `probes/phase13_webkit/p900_sys622_reachability.js` and
  `tools/tests/test_p900_sys622_logic.js` (upstream's 12-11 sys622 bench).
- **41 modified** include the graded docs this fork has been downgrading
  (`README.md`, `DISCOVERIES.md`, `STATE.md`, `STATUS.md`) **and** upstream's own
  doc refreshes, plus the core `exploit/*.js`.
- **Upstream still has the RTHDR bug**: its `kernel.js` lines 1827/2055 are
  `0x80`/`0x100` (the EINVAL bug this fork fixed to `0x78`/`0xF8` in `c0489dc`).
  Upstream does NOT carry the fix.

Why held, not merged: an unrelated-history merge would conflict on all 41 files
and risks regressing this fork's dated downgrades and bug fixes; rebase/reset is
forbidden by John's rules and would discard 262 commits of fork work. Which path
to take (hold / selectively port upstream's 2 new files + doc updates with the
same dated-downgrade treatment / full merge) is a judgment call on how John wants
the fork to relate to the rewritten upstream — reported to him by push
notification. **Until John decides, do NOT merge, rebase, reset or force-push;
keep committing fork-only offline work to this branch.** The branch's gates all
pass as-is.

Exact next step for the next run: do NOT re-attempt the upstream merge; check
whether John has answered the upstream-relationship question (push sent
2026-12-11). Continue offline branch work (see the exploit static-audit workflow
in progress this run).

## 2026-12-11, run 13b — cherry-picked the useful upstream changes (John's call)

John answered the run-13 escalation: "cherry pick only the useful changes from
upstream." Did NOT merge/rebase the unrelated upstream history; instead ported
only the genuinely-new, non-regressing, non-claim-re-asserting pieces, each with
upstream provenance in the commit and the facts re-verified here.

- **Batch A (`4a2dd79a`)** tool fixes: `send_probe.py` keeps collision capture
  paths relative when Python 3.12+ `mkdtemp` returns absolute (was leaking host
  paths into saved metadata); its new `test_capture_collision_safety` assertions
  + mkdtemp-absolute test; `progress.json` send_probe evidence-hash pin bumped to
  the fixed file (now matches upstream's pin); `commit.js` over-72 note to stdout
  not stderr. (upstream 81a61352, 03e64b7f)
- **Batch B (`c8aec898`)** `probes/phase13_webkit/p900_sys622_reachability.js`
  (read-only one-call sys622 probe, verbatim) + its offline dry-run
  `tools/tests/test_p900_sys622_logic.js` (adapted to read this fork's
  `exploit/native/arena.js` + `exploit/core.js`; 39/39 green under node) + a
  `skipUnless(node)` Python wrapper `tools/test_p900_sys622_logic.py` registered
  in both manifests. Bumped `progress.json` js_probe_files 97->98 and regenerated
  `research_progress.svg` (render_progress invariants). Note: upstream's own
  progress.json is stale at 97 vs its 98 js probes; this fork is consistent.
- **Batch C (`6dc58427`)** imported `SESSION_2026-12-01.md` section 16.19 (the
  one new upstream doc block) -- the author's offline EVFILT-15 assessment, which
  reinforces this fork's skepticism. Verified kevent=363/debug_init=560/
  thr_create=430 vs sysent and the REFUTED/ring-3 claims vs STATE.md +
  THREADING_ALIVE; dated import note added.

**Not ported (fork is ahead or identical):** every `|2` header line that points
back at the gitignored CLAUDE.md (fork uses CONTRIBUTING.md); upstream's
exploit/native/kernel.js (still carries the IPV6_RTHDR optlen bug the fork fixed
in c0489dc) and the other exploit/*.js; README/DISCOVERIES/STATE/STATUS/TODO/
CONTRIBUTING/tools-README (fork's dated downgrades + scrub docs). DISCOVERIES.md
has the identical 201 claims on both sides; only the fork's grade tags differ.
The 20 fork-only files are this fork's audit tooling + run log + review docs.

**Upstream relationship (run 13 item) is resolved:** per John, selective port
done, no wholesale merge; the fork keeps its own history. The unrelated upstream
history is NOT merged and should not be (would regress the fork). Next upstream
sync should again cherry-pick new useful commits, not merge.

Exact next step for the next run: upstream sync = cherry-pick only (never merge
the unrelated history). Then resume/act on the in-progress exploit static-audit
workflow's verified findings (see below).

## 2026-12-11, run 14 — upstream `POCs/` cherry-pick + acted on the exploit static-audit

Substantial run with two threads: (1) finished the upstream `POCs/` cherry-pick,
(2) completed and acted on the read-only exploit static-audit workflow
(`wf_0705211a-a42`, 16 agents, 0 errors).

**POCs/ cherry-pick (`c0915c8d`).** Upstream's newest commit `ecdf0fa8` added a
`POCs/` directory (8 files, per-stage WebKit->kernel write-ups with graded
evidence). Imported into the fork, verbatim, because the docs grade *more*
conservatively than even upstream's own `PROGRESS_AUDIT.md` (uncommitted /
externally-attributed captures are `[R]`, not `[M]`; "no kernel R/W" throughout),
so no downgrade rewrite was needed. Before import: confirmed all 55 cited in-repo
evidence paths exist in the fork; confirmed `link_audit` resolves the `POCs/`
relative links; sampled load-bearing `[M]` numbers against the committed captures
(POC04 getpid=0x22a/socket=0x16/close=0x0; POC05 base ...91800000/last ...979FF000;
POC03 fontStateChanged@+0x18, V65 0x41414141). Dated fork-note in `POCs/README.md`
records the import + verification.

**Exploit static-audit — acted on verified findings.** The workflow finished:
10 verified findings (1 refuted) + 5 completeness-critic gaps. I re-verified
every one here against committed ground truth before acting.

- **Fixed offline** (behaviour-preserving / docs only), each with a regression
  test registered in both manifests:
  - `b5f085a7` — `build_syscall_chain_buf` chain buffer under-allocated by 88
    bytes (trailing sleep block is a full `qwords_per_call`, reserved `+4`);
    silently overflowed the arena and clobbered `inf_ts`. Fix = reserve
    `qwords_per_call`. Test `tools/test_syscall_chain_alloc.py` (static +
    node-exec repro).
  - `69aa1811` — `__stack_chk_guard` RVA `0x39AC310` -> `0x394C310` (arithmetic
    error) in `kernel.js:730`, `DISCOVERIES.md:230`, `insane_ideas_BANK:177`,
    each with a dated correction note. Comment/doc only. Test
    `tools/test_kaslr_guard_rva.py`.
- **Documented, not changed** (console-dependent; `2f2ec2ef`, new section in
  `EXPLOIT_CODE_REVIEW_2026-12-11.md`): compat10.pipe(42) ABI misuse on the
  primary pipe-upgrade R/W path (`pipe_create`, PHASE 8 — **highest priority**)
  and in dead `kprobe_msgpeek`; pktopts nexthop(+0x08 vs decomp +0x18) /
  rthdr(+0x68 vs +0x70) offsets; `krecon` rtm_version/type byte swap (vs
  ALL_PROBES + the correct `kernel.js` sibling); `cr_sceAttr` bit 31 vs the
  committed privilege gate (bits 24/25 + byte+0x83 bit0); `SO_RCVTIMEO=0x20`
  (= SO_BROADCAST) vs committed `0x1006`; 14.10 offsets a byte-copy of 14.00
  dropping `wk_load_rax_rdi_ret` (POC disabled on 14.10; corroborates POC06's
  own `[R]` caveat); POC GDT-base store clobbered by per-call `pop_rax`;
  `STREAM_PAIR_COUNT=800` vs the 13.60 `expected` block (per-firmware index
  interaction — the audit's "must be 1700" is **not** a safe single-value fix,
  so documented only).
- **Refuted:** `FACE_CARRIER_COUNT=300`. Noted a test-coverage gap for
  socket-option / ioctl / MSG_* / field-offset constants.

Gate on every commit: `verify_offline` 624 (py3.13 + py3.11),
`tests.test_offline_verification` 5/5, `readme_claims_audit`/`discoveries_audit`/
`link_audit`/`kernel_symbol_crosscheck`/`scrub_check --staged` all green.

**Exact next step for the next run:** the exploit static-audit is fully actioned
(no offline fixes left). Highest-value remaining offline work, in order:
(1) add the constant-pinning test from the coverage gap (socket options / ioctls
/ MSG_* / rt_msghdr+cmsg offsets vs `findings/ALL_PROBES.md`) — this is
offline-actionable and would have caught D6/D7; (2) re-check upstream for new
commits past `ecdf0fa8` and cherry-pick only (never merge the unrelated history);
(3) the documented console-dependent findings (D1-D9) are a ready worklist for a
future console session — do NOT change exploit behaviour offline. Upstream sync
remains cherry-pick-only.

## 2026-12-11, run 15 (`1dc41cc8`, `dc2895a5`)

Acted on the run-14 "exact next step" (items 1 and 2): closed the exploit
static-audit's constant-coverage gap and synced the one new upstream commit.

- `1dc41cc8` - cherry-picked upstream `a791028b` ("docs(POCs): tighten grading
  and link POCs from README"), the only new commit past `ecdf0fa8`. It is two
  genuine grading tightenings plus an em-dash -> hyphen normalization, all
  mission-aligned (more conservative, not less): POC 01 title "cross-confirmed
  14.00" -> "reported on 14.00"; POC 03 summary now separates the [M] local
  pointer-walk from the [R] collaborator-bench RIP redirect. Ported
  cherry-pick-only (never merged the unrelated history). Kept the fork's
  provenance note in `POCs/README.md` (updated to record tracking `ecdf0fa8` +
  `a791028b`) and adapted the README `POCs/` callout to the fork's structure
  rather than importing upstream's badge/table. Verified both tightenings
  against the evidence re-checked in run 14.
- `dc2895a5` - `tools/test_abi_constants.py` (new): pins 20 named socket /
  protocol / IPv6-option ABI constants used across the native + webkit modules
  to canonical values, each corroborated live against `findings/ALL_PROBES.md`
  (two single-pass scans), with a documented console-dependent allowlist
  (`KNOWN_DIVERGENCES`) for the one real native divergence - `SO_RCVTIMEO=0x20`
  (= `SO_BROADCAST`) vs committed `0x1006` in `kernel.js` / `krecon.js` (=
  finding D7). IPv6 option numbers also cross-checked against the 14.22 decomp
  cases (PKTINFO 46, NEXTHOP 48, RTHDR 51, TCLASS 61, 2292PKTOPTIONS 25).
  Registered in both manifests (sorted). Also retitled the `EXPLOIT_CODE_REVIEW`
  coverage gap to "(test-only)" and recorded which items stay unpinned for want
  of committed ground truth (D6 `rt_msghdr` / cmsg field offsets;
  `DMEM_SIZE` / `DMEM_QUERY` ioctls - name collides with the memory-size entries
  in `ALL_PROBES`; `SO_USELOOPBACK` / `RTA_GENMASK` / `RTA_IFP` - absent from
  `ALL_PROBES`).
- Excluded from pinning (no committed canonical value / name collision): the
  items above plus `MSG_LEN` / `MSG_SIZE` (local buffer sizes, not ABI).

Gate on every commit: `verify_offline` (py3.13 + py3.11),
`tests.test_offline_verification` 5/5, `readme_claims_audit` /
`discoveries_audit` / `link_audit` / `kernel_symbol_crosscheck` /
`scrub_check --staged` all green.

Later commits this run: `f63abcb4` (this log entry) and `0b6b5883` (the P5 work
below). HEAD == `origin/claude/quirky-hamilton-si5hh5` == `0b6b5883`.

### P5 begun (same run) - `0b6b5883`

Ran the name<->address scoping measurement promised above (read-only scripts in
the scratchpad) and acted on what it found.

- **Name<->address axis (tsv canonical names): empty.** No `findings/kernel/*.md`
  line binds a tsv canonical function name to an address, so there is nothing to
  cross-check on that axis - the docs use *descriptive* labels (e.g.
  `rtsock_msg_buffer`, `pn_fileno`), not the table's canonical names. Measuring
  first avoided building a zero-signal tool.
- **Prose address claims: mostly not safely tsv-checkable.** The 33 prose
  `name<->addr` bindings outside the `func_/sub_` tokens the tool already covers
  are dominated by (a) `func_0xADDR(arg)` call-arg captures, (b) ioctl / sysctl
  request codes that merely look like `0x8...` addresses (`0x80308217`,
  `0x80084803`, FIONBIO `0x8004667E`, `0x80048002`), and (c) data symbols
  (`prison0`, `rootvnode`, `allproc`, `__stack_chk_guard`, `condvar`) correctly
  absent from a *function* table. The tsv is 14.22-only while these docs mix
  firmware versions, so a blind prose check would flag cross-firmware and
  data-symbol artifacts, not drift. The existing `func_/sub_` token scope is the
  right mechanism.
- **One genuine, firmware-independent finding, documented + pinned:** the 8-byte
  `dce_close` stub is cited at two different 14.22 addresses -
  `findings/state/DISCOVERIES.md` `0xffffffff808a1c90` vs the detailed decomp
  `findings/kernel/dce_hid_analysis_2026-12-07.md` `0xffffffff808a1ce0`. Both sit
  in a table gap (`0x808a14bd`..`0x808a32b0`), so the table cannot adjudicate;
  but internal arithmetic can - `0x808a1c90` is `0x250` (592) B into the 667-byte
  `dce_open` at `0x808a1a40` (interior to dce_open, not a separate entry),
  whereas `0x808a1ce0` sits just past dce_open's end (`0x808a1cdb`) and is
  consistent with the open/close/dispatch sequence. The authoritative 14.22 ELF
  is uncommitted, so flagged, not rewritten: corrected the tool's `dce_close`
  note (it had wrongly attributed `0x808a1c90` to dce_hid too), pinned the second
  address `0x808a1ce0` in `UNRESOLVED_ADDRS` (both resolve non-exact, tests
  green), regenerated the crosscheck report table, and added a dated note to the
  DISCOVERIES row leaving its value in place. Also incidentally fixed the
  crosscheck report's own mis-attribution of the dce_hid address.

**Exact next step for the next run:** P5's documentation-consistency pass is
substantively done (name<->address axis exhausted; the one real finding landed).
Remaining low-noise P5 candidates, only if cheap: the already-pinned
`func_0xffffffff80991c10` DISAGREEMENT (fetch-from-user vs `fd_get_file_wrapper`)
is console/IDA-dependent - leave documented; nothing else surfaced.

**P7 hygiene also scanned (read-only) this run and found thin:** `link_audit
--check` is clean (0 broken); README and `PROGRESS_AUDIT.md` agree at 90/100 with
no score drift; the other `NN/100` strings are per-finding confidence values or a
reclaim rate (README:49 `22/100`, already reconciled with STATE.md), not status
scores; dated headers are either current (`TODO.md`, `STATUS.md` 2026-12-11) or
intentionally historical point-in-time snapshots (`STATE.md` "as of 2026-11-16"),
which must not be rewritten. So no P7 edit was warranted.

**Backlog status:** P3b (exploit static-audit), P5, P6 and the P7 hygiene scan are
now done; the offline queue is close to exhausted. The live worklist that
remains is console/IDA-dependent (the D1-D9 findings in
`EXPLOIT_CODE_REVIEW_2026-12-11.md`, the `func_0xffffffff80991c10` disagreement,
the dce_close ELF confirmation) and must NOT be actioned offline. Next run: look
once for any genuinely new offline item (new upstream commits to cherry-pick; a
fresh claim/evidence mismatch); **if nothing worthwhile is found, that is the
first of the two consecutive empty runs** - if the following run is also empty,
apply the stop condition (log it, push, PushNotification John that the queue is
exhausted, disable the trigger). Upstream sync stays cherry-pick-only (never
merge the unrelated history).

## 2026-12-11, run 16 (`798fe727`) - ported upstream `5cede185` POC set with fork corrections

**This run was NOT empty** (the stop-condition counter stays at zero): the
upstream-sync step found one new commit, `5cede185` ("docs(POCs): add kernel-bug
analyses, full-chain candidates, ranked index"), and evaluating + porting it was
substantial, worthwhile work.

- Synced: origin up to date (`b412cb42`); upstream `master` now `5cede185`, one
  new commit past `a791028b`. Cherry-picked it (never merged the unrelated
  history).
- `5cede185` adds 17 files (~2326 lines): POCs `07`-`10` (static `[I]`
  kernel-bug analyses - IPMI H5 double-free, AIO P9-2 race, sysctl OID kind-flip
  R/W delivery, jailbreak-endgame ucred), `CHAIN.md`, `00-FULL-CHAINS-RANKED.md`,
  `chain-01`..`chain-10`, and `POCs/README.md` index sections. All content is
  conservatively graded (every kernel stage `[I]`; explicit "no kernel R/W, no
  jailbreak, panic likely, 14.22 does not transfer to 14.00/14.10").
- **Verification.** Ran a 6-agent read-only Workflow audit cross-checking every
  load-bearing graded/factual claim against the fork's committed evidence, then
  re-verified every flagged citation by hand (one agent citation was wrong -
  worker-hijack cited `DISCOVERIES.md:52`, which is actually about `/dev/dce` fd
  numbers; the correct grade is `README.md:52` - caught by hand-verification).
  POCs 08/09/10 are verbatim-safe. The recurring correction: POC 07, `CHAIN.md`,
  `00-FULL-CHAINS-RANKED.md` and chains 05/07/08/09/10 frame the IPMI H5 trigger
  as "reachability untested", which is *more optimistic* than the fork's committed
  2026-12-05 live tests - syscall 622 is reachable but the race is tested-BLOCKED
  (connect never enters `conn_wait` without an IPMI server; server-create cmd 0
  auth-gated `0x4E`; threadless WebKit process; `STATUS.md` "IPMI H5 RACE:
  BLOCKED" / "All race exploits: dead"; `DISCOVERIES.md:97,310`). Two smaller
  items: Worker-stack hijack is `[REPORTED]` (its one committed run failed,
  `README.md:52`); local 14.00 code-exec is `[PROVEN]` (`README.md:41`, committed
  log) distinct from the external `VERDICT 88`.
- **Treatment (honest, history-preserving).** Upstream prose kept verbatim; the
  three corrections recorded in a new dated `POCs/FORK_NOTES.md` (each with a
  verified committed citation), pointed to from an updated `POCs/README.md`
  provenance note and from short banners at the top of `POCs/07`, `CHAIN.md` and
  `00-FULL-CHAINS-RANKED.md`.

Gate on this commit: `verify_offline` 627 (py3.13 + py3.11; 6/8 skipped),
`tests.test_offline_verification` 5/5, `readme_claims_audit` /
`discoveries_audit` / `kernel_symbol_crosscheck` / `link_audit` (all POC
cross-refs resolve) / `scrub_check --staged` all green. HEAD ==
`origin/claude/quirky-hamilton-si5hh5` == `798fe727`.

**Exact next step for the next run:** the offline backlog (P3b exploit review,
P5, P6, P7) is otherwise done; the remaining worklist is console/IDA-dependent
and must NOT be actioned offline. Each run still does the upstream-sync step
first: if a new upstream commit lands, evaluate + cherry-pick it as here (audit
graded claims, hand-verify citations, record fork corrections as dated notes
rather than rewriting upstream). If a run finds NO new upstream commit and no
fresh offline item, that is the first of the two consecutive empty runs; if the
next run is also empty, apply the stop condition (log, push, PushNotification
John that the queue is exhausted, disable trigger `trig_0122USPQjKHiBm1L1aRzvLuc`).
Upstream sync stays cherry-pick-only.

## 2026-12-11, run 17 (c0c90bb7 code+tests; docs this commit)

- **Sync.** `git fetch origin` → already at `242cfb13`. `git fetch upstream
  master` → no change, upstream HEAD still `5cede185` (already ported in run 16);
  `git log 5cede185..upstream/master` empty. No new upstream work.
- **Project (P3b, exploit/ review — the real backlog item).** Ran an exhaustive
  7-way read-only adversarial static audit of `exploit/native/kernel.js` (six
  contiguous functional blocks: constants/probes, KASLR-leak/recon/workers,
  pipe/racer/H5, sysctl-OID/AIO/EVF/pktopts-kread, dump/cred/chains/pipe-upgrade,
  jailbreak/firmware-tables) and all of `exploit/webkit/arw.js`, each pass primed
  with the D1–D9 + already-confirmed list so only NEW issues surfaced. One block
  (607–1190, AF_ROUTE leak) was re-run standalone after a schema abort.
  **Every finding was hand-verified against committed decomp/captures before
  acting** (the "verify every citation" rule).
- **Fixed offline (4; commit `c0c90bb7`).** All on paths dead on retail 14.00
  (jailbreak/pipe-R/W run only after kernel R/W, unsolved on 14.00); each fix is
  behaviour-preserving or restores obvious intent vs committed ground truth:
  (F17-1) `thr_param.rtp` off-by-4 `+0x44`→`+0x48` (FreeBSD layout;
  behaviour-preserving, malloc zero-fills); (F17-2) 25 `Number(kaddr)+off`
  truncation sites in `kernel_pipe_upgrade`/`kernel_find_proc`/`kernel_jailbreak`
  → BigInt (PS5 kptr > 2**53 rounds in `Number()`; primitives already BigInt;
  console-dependent *values* like `sceAuthId` left unchanged); (F17-3)
  `KERN_OFFSETS['14.22']` rootvnode/pidhashtbl/pidhash_mask/allproc each
  `0x2000000` too low vs the "confirmed" committed absolutes minus text base
  (+ the two inline fallback literals; `kaslr_defeat_strategy.md` got a dated
  correction note, originals kept); (F17-4) arw.js `getterPairs=1700`→
  `${STREAM_PAIR_COUNT}` (telemetry-only). Regression test
  `tools/test_kernel_js_static_fixes.py` (static + node repros) pins all four,
  registered in `verify_offline` + the meta test.
- **Documented, NOT changed (console-dependent; this commit, in
  `EXPLOIT_CODE_REVIEW_2026-12-11.md` run-17 section).** D10 AIO
  `nbytes`/`buffer` swap vs `sys_669_deep.md`; D11 `kernel_pktopts_spray` TCLASS
  marker always EINVAL-rejected (path statically dead, like D4); D12
  IPV6_PKTINFO kwrite frees target on a zero write / rejects `0xff` low byte
  (per `ip6_setpktopt.c` case 0x2e); D13 `krw_kbase` never assigned → dead
  debug-menu block (wiring it enables kernel writes, console outcome unobserved);
  D14 AF_ROUTE `HDR_SIZE=92` vs proven `rt_msghdr`=152 (but `HDR=92` fired live
  on 14.00 → no kptr, leak sanitized regardless); D15 `cr_sceAuthId=0x…007` vs
  the committed `0x…010`/`0x…10003`; plus arw.js's firmware-shared JSC offsets
  (unverified on 13.60). Each carries a verified committed citation.

Gate on the code commit `c0c90bb7`: `verify_offline` 637 (py3 + py3.11;
skipped 6/8), `tests.test_offline_verification` 5/5, `readme_claims_audit` /
`discoveries_audit` / `kernel_symbol_crosscheck` / `link_audit` /
`scrub_check` all green. This docs commit touches only Markdown (re-gated below).

**Exact next step for the next run:** the offline backlog is now
substantially exhausted — P3b (exploit/ review) has had a full adversarial
line-by-line pass; the four clear static bugs it found are fixed+tested and the
six console-dependent findings are documented. Remaining work is
console/IDA-dependent (D1–D15 validations, the AIO/pktopts/PKTINFO remediations,
the AF_ROUTE header, the debug-menu wiring, the dce_close ELF confirmation) and
must NOT be actioned offline. Each run still does the upstream-sync step first
and cherry-picks any new upstream commit (audit graded claims, hand-verify
citations, record fork corrections as dated notes). **Stop-condition counter:
still 0** — run 17 did substantial worthwhile work (a backlog project executed +
4 fixes). If the NEXT run finds no new upstream commit AND no fresh offline
item, that is the first of the two consecutive empty runs; a second empty run
triggers the stop condition (log, push, PushNotification John that the queue is
exhausted, disable trigger `trig_0122USPQjKHiBm1L1aRzvLuc`).

## 2026-12-11, run 18 (commits 51d25f6f, 8a83963a, 9cff2aac, e274fae4, bdb3702a)

- **Sync.** `git fetch origin` → up to date at `17af9e05` (run-17 head). `git
  fetch upstream master` → **upstream advanced `5cede185`→`7e4d0786`** (20
  commits, 29 files, +1460/−130) — the first new upstream work since run 16.
  The whole run is an upstream-sync pass, cherry-pick/port-contents only (never
  merge the unrelated history), auditing graded claims and hand-verifying every
  citation, recording fork corrections as dated notes.
- **Stage 1 (`51d25f6f`).** Ported upstream's AF_ROUTE firing-status correction
  into `findings/kernel/af_route_leak_status.md` (UPDATE banner + a dated fork
  note grading it honestly) and **rewrote D14** in
  `EXPLOIT_CODE_REVIEW_2026-12-11.md`. **Integrity correction:** run 17's D14
  concluded the AF_ROUTE leak was "sanitized on 14.00 regardless of header size."
  Upstream commit `56298118` / issue #357 published committed bytes showing the
  over-read **DOES fire** read-only with the firing recipe (oversized RTA_DST
  `sa_len=0x58`, `HDR=0x98`, `rtm_addrs=0x41`). The run-17 D14 note stands in the
  log as written (history not rewritten); D14 and the af_route doc were corrected
  forward. The fork's `kernel_kaslr_leak` builds the *non-firing* variant (HDR=92,
  normal DST, `rtm_addrs=0x59`) → behaviour-changing reconstruction, document not
  fix. Also appended upstream SESSION §16.20–16.22 (five-boot byte verification,
  207→23 kill recount, why 14.10 can't be emulated) with a fork provenance note.
- **Stage 2 (`8a83963a`).** Ported upstream's kernel-decomp-manifest tooling:
  `tools/verify_kernel_decomp_manifest.py`, `tests/test_kernel_decomp_manifest.py`,
  `details/kernel-decomp/MANIFEST.csv` (417 rows) + README + cross-dir review.
  Verified all 417 manifest paths exist on disk (0 missing); registered the test
  in both gate files (sorted).
- **Stage 3 (POC + README reconciliation, this continuation).**
  - `9cff2aac` — ported upstream's **POC 11 (namedobj heap-spray 557/558)** with
    a dated fork banner: grade **[M]→[R]** (the create/delete/reclaim confirmation
    is live-UDP telemetry = this fork's `[REPORTED]`, DISCOVERIES L95/L96/L124; the
    §2–§5 decomp layout + addrs `0x..ceee40/fc0` + zone `0x..82aca850` are `[I]`
    and **not in this fork's corpus** — `HANDOFF_2026-12-05.md:107` shows the
    source on an external `M:\` path). Added a README index subsection + FORK_NOTES
    item 4.
  - `e274fae4` — **chain docs sync.** 3-way merged `00-FULL-CHAINS-RANKED.md` and
    `CHAIN.md` (took upstream's AF_ROUTE-slide body, re-applied the fork banners
    upstream dropped: IPMI-H5 tested-blocked + [PROVEN] local-14.00 getpid). Then
    verbatim-ported `09-sysctl-oid-krw-delivery.md` + `chain-01..chain-09`
    (run-16 central-FORK_NOTES model). A red-flag scan confirmed every change is
    the AF_ROUTE-slide correction only — no re-assertion of a fork-downgraded
    claim (IPMI H5 stays untested/blocked, Worker-hijack stays [R]). FORK_NOTES
    item 2 broadened to all chains now carrying "bench-proven".
  - `bdb3702a` — **README r229834 conflation fixed + AF_ROUTE 14.00 grade
    reconciled.** README's honest-status line said "the AF_ROUTE stack leak was
    patched in Sony build r229834" — wrong: r229834 is the CVE-2026-3038 PF_ROUTE
    *overflow* patch (DISCOVERIES L114, STATUS.md L16); the read-only RTA_AUTHOR
    over-read is reported to still fire. Corrected inline (dated), keeping the true
    "KASLR not yet solved on 14.00" headline. **Integrity follow-up on e274fae4:**
    the ported chains present "[R] five cold boots / PR #365 37/37 re-verified" as
    fact, but the fork's committed verdict
    (`findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md`, DISCOVERIES L60) is
    narrower — **only boot A is byte-verified (grade S); B–E / five-boot / absolute
    slides are reporter-asserted** (B–E have no reply hex, truncated hashes, host
    logs absent from this tree). Added **FORK_NOTES item 5** to govern the chains'
    wording centrally and tightened the af_route fork note (its own "five
    SHA-256-verified" line overstated → grade-S-for-boot-A / [R]-for-the-rest).
- **Reconnaissance that de-risks the next run (read-only, no edits).**
  - **`exploit/*.js`: the fork is STRICTLY AHEAD — port NOTHING from upstream.**
    The `HEAD..upstream` "new" lines in `kernel.js` are the *pre-fix/buggy*
    versions of exactly what run 17 fixed: wrong KERN_OFFSETS
    (`0x1E3B510`/`0x15B9E38`…), wrong `thr_param + 68` rtp, and `Number(...)` sites
    the fork converted to BigInt. `boot.js` (run-16 POC batch validation) and
    `rop.js` (run-16 ROP length guard) are also fork-ahead. The uniform 2-line
    header change is upstream pointing to the **gitignored `CLAUDE.md`** while the
    fork correctly points to the committed `CONTRIBUTING.md`. A bulk
    `git checkout upstream -- exploit/*.js` would REVERT the fork's fixes and break
    `test_kernel_js_static_fixes.py` / `test_poc_batch_validation.py` /
    `test_rop_chain_bounds.py`. Upstream has **no new exploit functionality** the
    fork lacks.
  - **P6 is DONE.** `AGENT_PROMPT.md` / `AI_HANDOFF_PROMPT.md` already carry dated
    2026-12-11 notes repointing from gitignored `CLAUDE.md` to committed
    `CONTRIBUTING.md` / `findings/DEAD_ENDS.md` and fixing the stale repo name;
    upstream still points to `CLAUDE.md` + the old name. The residual "CLAUDE.md"
    mentions in the fork are intentional (inside those dated notes).

Gate on every commit this run: `verify_offline` (py3 + py3.11) rc=0 (637→643
after Stage 2), `tests.test_offline_verification` ok, `readme_claims_audit` /
`discoveries_audit` / `kernel_symbol_crosscheck` / `link_audit` /
`scrub_check --staged` all rc=0.

**Exact next step for run 19 (upstream sync NOT finished — remaining items).**
Do the normal sync step first (`git fetch upstream master`; if HEAD moved past
`7e4d0786`, evaluate the new commits). Then finish the `7e4d0786` reconciliation,
all read-only-verified as genuinely upstream-new (fork NOT already ahead):
  1. **`findings/state/DISCOVERIES.md`** — 201-line `HEAD..upstream` delta, MIXED
     (fork has its own `[REPORTED]` rows upstream lacks; upstream has new rows).
     Careful 3-way merge, gated by `discoveries_audit --check`. Do NOT bulk-checkout.
  2. **Small mixed doc deltas** — `details/STATE.md` (4), `findings/state/STATE.md`
     (12), `STATUS.md` (21), `KRECON-14.10-RESULTS.md` (9), `TODO.md` (26),
     `CONTRIBUTORS.md` (4), `findings/GOLD_VECTORS_2026-10-19.md` (2),
     `findings/2026-10-25/README.md` (6), `insane_ideas_BANK_2026-12-07.md` (2),
     `probes/INDEX.md` (1), `tools/README.md` (17), `tools/pup14/README.md` (2).
     Diff each; take upstream-new content, preserve fork-ahead content, dated notes
     where a claim is sharpened. `CONTRIBUTING.md` (35) — fork HAS it, upstream may
     have changed/removed it; check direction before touching.
  3. **Three new upstream bench scripts** — `tools/tests/afroute_diff.js` (+49),
     `kills_census.js` (+68), `verify_1400_five.js` (+110), and the
     `test_p900_sys622_logic.js` (14) delta. Decide whether to port as
     `skipUnless(node)`-guarded evidence/regression tests (consistent with the
     fork's node-guarded tests) or leave referenced-only. NB `verify_1400_five.js`
     is already cited by the af_route doc; if ported, honor FORK_NOTES item 5
     (grade S / boot-A-only; it checks bytes the fork does not hold for B–E).
  4. **`exploit/*.js`: confirm fork-ahead and port nothing** (already analyzed;
     just re-confirm `arw.js`'s 4-line delta is header + run-17 getterPairs).
**Stop-condition counter: still 0** — run 18 did substantial worthwhile work (a
real upstream sync across 5 commits + an integrity catch on the AF_ROUTE grade).
The queue is NOT exhausted (upstream-sync items 1–3 above remain). Only if a
future run finds no new upstream commit AND no fresh offline item do the two
consecutive empty runs begin; a second empty run triggers the stop condition
(log, push, PushNotification John that the queue is exhausted, disable trigger
`trig_0122USPQjKHiBm1L1aRzvLuc`). Upstream sync stays cherry-pick/port-only.

## 2026-12-11, run 19 (`02ab6f22`, `0f8831ad`, `463b7430`)

Three commits: a kernel-recon port, the P5 name→address cross-check, and the
close-out of the upstream `7e4d0786`/`e7f02fe5` reconciliation. Gate green on
every commit (`verify_offline` py3 + py3.11 rc=0, 643→650 tests; `scrub_check
--staged`, `readme_claims_audit`, `discoveries_audit`, `link_audit`,
`kernel_symbol_crosscheck` all rc=0).

- **Sync.** `git fetch origin` already-up-to-date; `git fetch upstream master`
  moved `7e4d0786 → e7f02fe5` (1 new commit, the `kernel-recon/` near-source
  reconstruction notes). No commits past `e7f02fe5`.
- **`02ab6f22` — ported `kernel-recon/` (7 files)** from upstream `e7f02fe5` with
  fork grading: `BUG_SURFACE.md` Lead 3 namedobj `[M] → [R]` on the three runtime
  lines + summary row, citations retargeted to the fork's `DISCOVERIES.md`
  L95/L96/L124, and a central grading/citation-reconciliation note after the
  legend; `README.md` fork note recording the port and that the CSV independently
  confirms the run-17 KASLR-RVA fix (`rootvnode 0x3E3B510` etc.) and the AF_ROUTE
  grade-S position. The `symbols_named_14.22.csv` (8,319 named functions) is
  offline-safe (12 "token"-substring hits are benign symbol names). Updated the
  POC-11 banner: the 557/558 addresses are now corroborated by the ported CSV as
  `[I]` decomp symbols; the `sys55x` C files and zone `0x82aca850` are still not
  in the fork tree.
- **`0f8831ad` — P5 name→address cross-check (backlog P5).** New
  `tools/kernel_name_addr_crosscheck.py` is the complement to
  `kernel_symbol_crosscheck.py` (which does address→name): wherever a doc asserts
  `` `symbol` = / @ / (addr) `` it confirms the address is one
  `kernel-recon/symbols_named_14.22.csv` gives for that symbol. **Result: 29
  distinctive citations across `findings/kernel/*.md` + `kernel-recon/*.md` all
  agree; 0 mismatches** — a clean negative result, the symbol citations are
  internally consistent. The 19 "disagreements" from the exploratory pass were all
  comma-list adjacency artifacts; the one survivor (`assembly_followup_1422:14`
  "calls `id_wlock` at `0x..5bb492`") is a call-site instruction address, not an
  entry assertion (`id_wlock` entry is `0x..5a2e90`), so "at" is excluded by
  design. Added `tools/test_kernel_name_addr_crosscheck.py` (pins the AF_ROUTE +
  `ipmi_*_kid` citations, a ≥25 coverage floor, report sync), registered in both
  gate files (sorted), and the report
  `findings/KERNEL_NAME_ADDR_CROSSCHECK_2026-12-11.md`.
- **`463b7430` — closed the upstream reconciliation** the run-18 log left open.
  Reviewed the fork against `upstream/master` file by file; the run-18 next-step
  over-estimated what remained. Corrected findings:
  - **`DISCOVERIES.md` is NOT a mixed 3-way merge** — the fork strictly subsumes
    upstream: 177/177 facts present and fork-graded; upstream's one unique row is
    the `__stack_chk_guard` RVA the fork already corrected
    (`0x39AC310 → 0x394C310`, base `0x80210000`). Nothing to port; a merge would
    revert the fork correction and break `discoveries_audit`.
  - **Three bench scripts → reference-only** (`FORK_NOTES.md` item 6):
    `afroute_diff.js` / `kills_census.js` / `verify_1400_five.js` all hardcode the
    author's `C:/Users/renat/...` path; two call `gh api` against the renamed
    `ZigZagBoi1/PS5-14.10-Research` repo (network, not offline-portable);
    `verify_1400_five.js` would re-assert the five-boot `37/37` the fork grades
    reporter-asserted (item 5). The fork already holds their conclusions in prose.
  - **`CONTRIBUTORS.md` — ported 3 attribution additions** for work the fork
    carries (Rajkamal #357 verdict + STATE/TODO refresh; Guilherme Athayde
    collision-capture path fix; hex0x42424242 p900 sys622 probe).
  - **`TODO.md` — tightened** the fork's own "real syscalls … proven on 14.00"
    header to the README's PROVEN/REPORTED split (only `getpid`-from-chain has a
    committed log; `README_CLAIMS_AUDIT` claim C refutes the broader suite), dated.
  - Everything else is fork-ahead and left as-is: all `+N/-0` docs; the ephemeral
    `details/STATE.md` / `findings/state/STATE.md` upstream workflow state; the
    fork-ahead corrections in `2026-10-25/README.md` (probe renames),
    `GOLD_VECTORS` (results→details path), `insane_ideas_BANK` (same RVA
    correction); `test_p900_sys622_logic.js` (fork added a self-contained
    `readFirst()` fallback); and `exploit/*.js` (fork strictly ahead, run-18 recon
    re-confirmed).

- **`a1da9a6f` — completed P3b `exploit/` review coverage.** The earlier passes
  named `kernel.js`/`arw.js`/`boot.js`/`rop.js`/`payload.js`/`krecon.js`/`kprobe.js`
  but not the bootstrap/conversion/userland-helper layer. Read `core.js`,
  `main.js`, `call.js`, `arena.js`, `userland.js` static + offline; **no clear
  static bug found.** Verified: `FW_VERSION` set by `version.init()` before
  `main.js` reads it; `core.js` parses the UA minor as hex (so `14.10`/`14.22`
  hit the offset filenames); `call.js` bounds the return offset and keeps `rsp`
  reconstruction under 2^53; `arena` `malloc` returns a Number so `userland.js`'s
  `buffer + Number(done)` is never a `BigInt+Number` TypeError; `sysctlbyname`
  `{0,3}` mib; `send_network` network byte order; the `core.js` `SYSCALL` table is
  already pinned by `test_exploit_syscall_numbers.py`. Hardening (test-only):
  added `exploit/core.js` to `tools/test_abi_constants.py` `MODULES` so the
  `AF_INET`/`AF_INET6`/`SOCK_STREAM`/`SOL_SOCKET` *definitions* (previously only
  checked at use sites) are pinned — the D7 class, closed at source; all canonical,
  suite stays green. RE'd struct offsets stay `[REPORTED]` (console-dependent).
  Review doc updated with a "Run 19" coverage section.

**P7 checked this run — no genuine item.** Before closing run 19 I ran the hygiene
sweep: `link_audit --check` is green (no broken intra-repo links), and a grep of
the whole tree for overstated headlines (`kernel r/w achieved|KASLR
defeat(ed)/solved|jailbreak achieved|arbitrary kernel read/write confirmed`,
excluding dated session records / the run log / `DEAD_ENDS.md`) found **nothing to
fix**: every `KASLR defeat` / `kernel R/W` occurrence in the active docs is either
a stage/goal name (the chains, `CHAIN.md`, `EXPLOIT_CHAIN_DESIGN.md`,
`AGENT_PROMPT.md`) or explicitly negated ("all dead", "does not demonstrate", "not
established", "a per-boot slide, not an absolute base, [R]/[M]"). The active status
docs (`README`, `TODO`, `STATE`, `STATUS`, `DISCOVERIES`) are current and carefully
graded. No stale headline contradicts the grade set, so no edit was made (forcing
one would be make-work and risk inconsistency). The only `TODO.md` overstatement
found was already fixed in `463b7430` this run.

**Exact next step for run 20.** Upstream sync, P5, the P3b `exploit/` review, and
the P7 hygiene check are all DONE; the fork is fully reconciled with `e7f02fe5`,
every `exploit/` module has been read (clear static bugs fixed with repro+tests;
D1–D15 + the RE'd-offset items documented, not changed, per John's rule), and the
named backlog (P3b/P5/P6/P7) is now empty. The big blocker (kernel R/W, KASLR on
14.00) needs a console and **cannot be advanced offline**, so the offline queue is
effectively exhausted. Run 20: do the normal sync first (`git fetch upstream
master`). **If upstream advanced past `e7f02fe5`,** evaluate/port the new commits
with fork grading (cherry-pick/port-only) — that is real work, counter resets.
**If upstream did NOT advance and there is no genuine fresh offline item,** run 20
is the **first** empty run (set the counter to 1, say so in the log, push). If run
21 is also empty, that is the two consecutive empty runs → log it, push,
PushNotification John that the offline queue is exhausted, and disable trigger
`trig_0122USPQjKHiBm1L1aRzvLuc`. **Counter after run 19: still 0** — run 19 did
substantial worthwhile work (kernel-recon port + P5 tooling + reconciliation close
+ P3b completion + P7 check). Never fabricate a console result or invent marginal
make-work to keep the queue alive.

---

## Run 20 — 2026-12-11 (absolute↔RVA base cross-check; 4 base-confusion fixes)

**Sync.** `git fetch origin claude/quirky-hamilton-si5hh5` → origin still at
`80559bf6` (run-19 HEAD, no new commits). `git fetch upstream master` → still
`e7f02fe5` (no new upstream commits to evaluate/port). Working tree clean at start.

**Run 20 is NOT an empty run — a genuine fresh offline item existed.** The two
existing consistency tools cover address→name and name→address, but nothing
checked the *arithmetic* axis: absolute unslid VA ↔ RVA. Run 17's F17-3 found a
recurring "base confusion" bug there, and I had not yet built a gate for it or
swept the whole tree for leftovers. So the offline queue was not exhausted.

**Built `tools/rva_base_crosscheck.py` (+ test + report)** — the third axis. It
verifies `(absolute & 0xffffffff) - 0x80210000 == RVA` across `findings/**/*.md`
and `kernel-recon/**/*.md`. Key design points, each hand-verified:
- **Scope = 14.22 unslid image only.** First draft flagged 23 "violations" — all
  false positives in `*_14_10*` evidence files, which are KASLR-*slid* runtime
  addresses on their own consistent base (`0xffffffff8a9c0000`, so
  `VA - 0x8a9c0000 == RVA`). A histogram showed a clean gap: the unslid 14.22
  image occupies low-32 top-bytes `0x80`–`0x84` (highest global rootvnode
  `0x8404b510`), the slid 14.10 cluster starts at `0x8a000000`. Restricted the
  absolute window to `[0x80210000, 0x85000000)` → exactly the unslid image.
- **Documented divergences are tolerated** (reconciliation markers: "recomputed",
  "source states", "DISCREPANCY", "base `0x82210000`", "reconcile", …), mirroring
  the `KNOWN_DIVERGENCES` pattern in `test_abi_constants.py`. Multi-RVA lines are
  informational, never failed. I hand-audited every CHECKED (28), DOCUMENTED (12)
  and MULTI (6) line before trusting the tool.
- Final: **28 checked, 0 un-documented violations, 12 documented, 6 multi.**

**Four genuine base-confusion values corrected** (each a dated in-place note that
preserves the old value + arithmetic — never a silent rewrite, per John's rule 1):
1. `findings/state/DISCOVERIES.md:235-236` — rootvnode `0x1E3B510`→`0x3E3B510`,
   pidhashtbl `0x15B9E38`→`0x35B9E38`, allproc `0x15B9EA0`→`0x35B9EA0`. (Not
   runtime-grade rows; discoveries_audit runtime-row count unchanged at 88.)
2. `findings/state/STATUS.md:806-807` — same three (Key kernel addresses list).
3. `kernel-recon/KASLR_OFFSETS_POINTERS_GUIDE.md:297-298` — the pidhashtbl/allproc
   Note cells wrongly said "matches subtraction"; corrected to flag the
   discrepancy (`0x837c9e38 - 0x80210000 = 0x35B9E38`, not `0x15B9E38`), matching
   the rootvnode row. Ported-doc fork correction.
4. `findings/state/STATE.md:6217` — **surfaced by the new tool** during the
   multi-line audit: maxcpus OID base VA was `0xffffffff82b0f8c0`, inconsistent
   with its own base RVA `0x290f8c0` by `0x10000`. Under the doc's own text base
   `0x80210000` (same base its handler arithmetic uses: `0x80478758 - 0x80210000 =
   0x268758`) the VA is `0xffffffff82b1f8c0`, matching `OFFSETS_...:50`. A `b0`→`b1`
   typo; RVA was right. The separate runtime data pointer `0x82b0f7f0` was left
   alone. This is the tool earning its keep on the first run.

After this, `--report` confirms **every** base-confused literal left in the tree
(`0x1E3B510`/`0x15B9E38`/`0x15B9EA0`/`0x39AC310`) sits in a reconciliation,
history, or dated-correction context — no raw uncorrected value remains.
`kaslr_defeat_strategy.md` L13-15 (wrong originals) + L19-21 (dated correction
block) were already correct and left as-is.

**Gate (all green).** `rva_base_crosscheck --check` rc=0; new test
`tools/test_rva_base_crosscheck.py` 12/12 on py3.10 and py3.11, registered in
both gate files (sorted). `verify_offline` **662 tests** OK on py3.10 (skipped=6)
and py3.11 (skipped=8); `tests.test_offline_verification` OK both; readme /
discoveries (PROVEN 8 / PARTIAL 12 / CONTRADICTED 1 / REPORTED 67 = 88, unchanged)
/ link / kernel-symbol / name-addr audits rc=0; `scrub_check --staged` clean.

**Commit `d0d19b19`** (9 files, +540/-11), pushed to
`origin/claude/quirky-hamilton-si5hh5`; origin == local == `d0d19b19`.

**Exact next step for run 21.** Normal sync first (origin + `upstream master`). If
upstream advanced past `e7f02fe5`, evaluate/port with fork grading (counter
resets). Otherwise look once more for a genuine fresh offline item. The named
backlog (P3b/P5/P6/P7) is empty and the three consistency axes (addr→name,
name→addr, abs↔RVA) are now all tooled and green; the remaining big goals (kernel
R/W, KASLR on 14.00) need a console and cannot be advanced offline. **If run 21
finds no genuine fresh item, it is the FIRST empty run** (set counter to 1, say so,
push). If run 22 is also empty → two consecutive empty runs → log, push,
PushNotification John that the offline queue is exhausted, and disable trigger
`trig_0122USPQjKHiBm1L1aRzvLuc`. **Counter after run 20: still 0** — run 20 did
substantial worthwhile work (new consistency tool + test + report + 4 real
corrections, one tool-surfaced). Never fabricate a console result or invent
make-work to keep the queue alive.

---

## Run 21 — 2026-12-11 (console test handoff guide — owner-requested)

**Sync.** origin `claude/quirky-hamilton-si5hh5` and `upstream/master` both unchanged
(`ea38d235` / `e7f02fe5`); nothing to merge; working tree clean.

**This run served a live owner request** that is also substantial offline work: John asked
for an extremely thorough console-test plan he can hand to a **new session** to guide him
through on-device testing. (He first asked whether "we" should do console tests; I declined —
this session is offline-only by directive and has no console — and offered to prepare the run
instead, which he accepted.) Building the plan is the run's substantial work; counter stays 0.

**Method (workflow + hand-verification).** Ran a 7-agent survey workflow (one reader per
exploit-chain subsystem: capture infra, WebKit foothold, native exec/ROP, AF_ROUTE KASLR
leak, kernel R/W, offsets/KASLR slide, graded console-blocked inventory) to gather exact
marker strings, pre-registered predictions, current grades and file:line citations (0 agents
errored/empty). Per John's rule I then **hand-verified every load-bearing citation** against
the tree before writing it: host.py CLI (`exploit/host/host.py:447-459`), the getpid-PROVEN
capture (`beacons_20261207_192754.log:40,43,49`), the marker lines in `boot.js`/`core.js`/
`arw.js`/`kernel.js`, the D14 non-firing-vs-firing recipe (`EXPLOIT_CODE_REVIEW…:390-412`),
the R/W gates (`kernel_rw_gap_audit…:12-13`), POC 06's clean-run chain, and the README grade
set. Survey output saved at `/tmp/claude-0/s/597385993623/scratchpad/survey_parsed.json`.

**Layout realities uncovered (and baked into the guide so paths are correct):** the chain is
`exploit/` served by `exploit/host/host.py` — there is **no** `zig-userland/` dir here; the
runbook's `F:\zigexploit\zig-userland` + `scripts/preflight.py|history.py|triage_run.py` are
the owner's **host-side copy**, not committed. The gap-audit/runbook `kernel-exploits/*.md`
analysis docs live under `findings/kernel/` in this tree; the staged `staged_ipmi_abi_probe.js`
and `check_poc.js` are **host-copy-only** (not committed) — the guide says so rather than
pointing at a non-existent path.

**Deliverable:** `findings/CONSOLE_TEST_HANDOFF_2026-12-11.md` (251 lines). Orients a guiding
session (guide-only, never fabricate, [PROVEN] only with a committed raw log), gives the
marker glossary + fast-classification table, and lays out **honest readiness tiers**: T1
WebKit getpid [PROVEN] (re-confirm/extend 14.10), T2/T3 foothold cold-boot reclaim rate,
T4 syscall batch + UDP exfil (claim C) — all runnable now; then the **GATED** T5 AF_ROUTE
KASLR (shipped build is the D14 non-firing recipe; firing recipe HDR 0x98 / DST sa_len 0x58 /
rtm_addrs 0x41 needs an offline reconstruction first) and T6 kernel R/W (gates empty; IPMI-622
ABI wrong). Per-phase actions / pre-registered predictions / outcome→grade, the capture-and-
commit workflow, and a verified source map.

**One gate fix worth noting:** the first draft's Phase-E anchor line pasted two in-window
absolutes (`0xffffffff83b5c310` + `0xffffffff80210000`), which `rva_base_crosscheck` counted
as a 7th multi-value line, breaking the run-20 RVA report-sync test (pins "6 multi"). Reworded
the line to cite the anchor by RVA + low32 only (no in-window absolute), restoring 28/0/12/6
and leaving the run-20 report untouched.

**Gate (all green).** verify_offline **662** OK on py3.10 (skipped=6) and py3.11 (skipped=8);
rva_base_crosscheck `--check` 28/0/12/6; readme / discoveries (88 runtime rows, unchanged) /
link / kernel-symbol / name-addr audits rc=0; scrub `--staged` clean.

**Commit `9d01da35`** (1 file, +251). Pushed to `origin/claude/quirky-hamilton-si5hh5`.

**Exact next step for run 22.** Normal sync first. If the owner reports back from a console
session with committed beacon logs, the highest-leverage offline follow-ups are: (a) ingest a
new getpid capture and re-confirm/extend [PROVEN]; (b) settle claim G's reclaim-rate wording
from a committed cold-boot log; (c) move claim C rows on a committed UDP-exfil capture. The
two code-reconstruction items the handoff marks GATED are the next *offline* projects if no
captures arrive: build the AF_ROUTE **firing recipe** (D14) and correct the **IPMI-622 ABI**
(`kernel_rw_gap_audit…:28-32`) — each with a Node repro + regression test, minimal diff, and
documented-not-run until a console confirms, per John's rules. **Counter after run 21: still
0** — run 21 produced a substantial, verified deliverable the owner asked for. Never fabricate
a console result or invent make-work to keep the queue alive.

---

## Run 22 — 2026-12-12 (AF_ROUTE KASLR firing recipe pinned offline — D14)

**Sync.** origin `claude/quirky-hamilton-si5hh5` == `2b6ad6fe` and `upstream/master` ==
`e7f02fe5`, both unchanged since run 21; nothing to merge; working tree clean. No console
captures arrived, so per the run-21 next step this was an offline run on a GATED item.

**Chose D14 (AF_ROUTE firing recipe) and scoped it to the one offline-legal shape.** Rebuilding
the live `kernel_kaslr_leak` to fire is console-dependent (document-not-fix, John's rule 3), so
I did **not** touch exploit code. The genuine offline gap I found on investigation: the only
executable checks of the firing recipe (`tools/tests/verify_1400_api.js`, `echo_boundary.js`)
fetch sanechkin79's bytes **live** from the out-of-scope `ZigZagBoi1/PS5-14.10-Research` repo
plus a Windows host log — so neither runs in CI nor from an offline session, and the recipe the
console handoff's **Phase E** depends on was unpinned in the offline gate. Filled it with a
self-contained consistency axis (same shape as run 20's `rva_base_crosscheck`).

**Method.** Read the byte-verified sources (`findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md`,
`verify_1400_api.js`, `findings/kernel/af_route_leak_status.md`, SESSION §16.4/§16.15/§16.20),
then **independently recomputed every arithmetic constant** (implied RVAs, inter-site deltas,
uniform cross-build delta, per-boot reconstruction, over-read geometry) in a scratch script
before pinning it — all matched exactly.

**Deliverables (commit `b4f6e97c`, 7 files +603).**
- `tools/afroute_firing_recipe_crosscheck.py` (`--check`/`--report`, 26 checks): reconstructs the
  firing-recipe REQUEST from the documented field map (structural only — undocumented header/pad
  bytes are filler, so its SHA-256 is **not** the recipe's; the two real SHA-256s are pinned as
  provenance strings), asserts the over-read geometry (reply len 0x1c8; `rtm_addrs` algebra
  0x47==0x41|GW|NETMASK; 28-byte echo from +0xc8 → kernel data +0xe4, with the qword-aligned
  +0xe0 "mixed" reconciliation; four sites 8-aligned in `[0xe4,0x1c8)`), the slide arithmetic
  (boot-A implied RVAs 0x9e3db7/0x277d910/0x3b5c310/0xd08650; slide-independent inter-site deltas
  0x1d99b59/0x13dea00/0x324899; low16 3db7/d910/c310/8650; uniform 14.10−14.00 bootA = +0x46690000;
  per-boot A–E reconstruction), and a **doc-sync guard** (every canonical qword low32 + both
  SHA-256s still present in the committed evidence files).
- `tools/test_afroute_firing_recipe_crosscheck.py` (19 tests; expected values restated
  independently of the tool's constants), registered in the gate (SAFE_TEST_MODULES + expected
  tuple, sorted between `test_abi_constants` and `test_analyze_oracle_scan`).
- `findings/AFROUTE_FIRING_RECIPE_SPEC_2026-12-12.md` (report; embeds `summary()` verbatim for a
  report-sync test; firing-vs-non-firing table, geometry, slide arithmetic, honest grade, the
  offline↔console boundary).
- Dated cross-reference notes in `EXPLOIT_CODE_REVIEW` (D14) and `af_route_leak_status.md`.

**Grade kept honest throughout:** 14.00 boot A = **S** (sanechkin79 #357 bytes byte-verified
offline; not [M]/PROVEN — no local console capture); boots B–E / "five cold boots" / absolute
slides = **[R]** (B–E arithmetic only, no reply hex); 14.10 = **[M]** upstream bench, not
reproduced here. Read-only per-boot slide, **not** an absolute base, **not** kernel R/W, distinct
from CVE-2026-3038. One test bug caught and fixed before commit: the doc-sync *test* over-specified
*where* the full 64-hex SHAs live (verdict doc has only truncated SHAs; the full ones are in
`verify_1400_api.js`) — the tool itself searches across all evidence files and was correct.

**One regression watched:** the new report doc introduces no in-window (14.22) absolute — the
canonical qwords have low32 ≥ 0x8c…, above the `rva_base_crosscheck` window top 0x85000000 — so
that tool stays **28/0/12/6** (confirmed after). 

**Gate (all green, both pythons).** verify_offline **681** OK py3.10 (skipped=6) / py3.11
(skipped=8); `test_offline_verification` OK both; afroute `--check` 26/26; rva_base_crosscheck
`--check` 28/0/12/6; readme / discoveries (88 rows, unchanged) / link / kernel-symbol / name-addr
audits rc=0; scrub `--staged` clean. **Pushed** to `origin/claude/quirky-hamilton-si5hh5`.

**Exact next step for run 23.** Normal sync first (origin + upstream master). If the owner reports
back with committed beacon logs, the captures take priority: (a) ingest a new getpid capture →
re-confirm/extend [PROVEN]; (b) settle claim G's reclaim-rate wording from a committed cold-boot
log; (c) move claim C rows on a committed UDP-exfil capture; or, now that the AF_ROUTE firing
spec is pinned, (d) if a committed `0x1f0/0x41` fork capture arrives, upgrade the 14.00 lane S→[M]
and run `afroute_firing_recipe_crosscheck` against the real bytes. If no captures arrive, the
remaining GATED offline item is the **IPMI-622 ABI** correction (`findings/kernel/
kernel_rw_gap_audit_2026-12-05.md`:28-32; the staged `staged_ipmi_abi_probe.js` is host-copy-only)
— document the correct ConnectRequest ABI offsets with a Node/py repro + regression test, minimal
diff, documented-not-run until a console confirms, per John's rules; the same "pin the spec
offline, don't change live behaviour" shape worked well here. **Counter after run 22: still 0** —
run 22 filled a real offline gap (the firing spec the console handoff depends on was unpinned in
the gate) with a verified tool+test+report. Never fabricate a console result or invent make-work
to keep the queue alive; if run 23 and one more find nothing genuine, trip the two-empty-run stop
condition (log, push, PushNotification John, disable `trig_0122USPQjKHiBm1L1aRzvLuc`).

---

## Owner-requested follow-ups — 2026-12-12 (post run 22, interactive)

Two owner requests while John was piping the handoff into a separate guiding session. Both
offline, both gated green, no console contact, no live-chain behaviour change.

**(1) Console handoff updated to point at the pinned AF_ROUTE spec** (commit `59faa128`). Run 22's
`AFROUTE_FIRING_RECIPE_SPEC` + tool made the handoff's Phase-E / T5 stale (they told the guiding
session to fetch reporter bytes via `gh api` from the out-of-scope repo). Added dated 2026-12-12
notes to the header, scaffolding list, T5, Phase E and the Appendix pointing at the committed
offline spec, keeping the honest "applying it to the live `kernel_kaslr_leak` is still
console-gated" framing. Doc-only; rva stayed 28/0/12/6; full gate green both pythons; pushed.

**(2) Trimmed Phase-D payload prepared** (commit `329bcfef`). The guiding session's intake asked
whether `payload.js` is a clean socket/sendto/nanosleep batch. Read the committed file: it is the
"RAGE" batch (mmap-RWX-at-fixed-addr → self-written SGDT execute → GDT gadgets, *then* the
syscalls; sendto sprayed to a hard-coded target) — has socket/sendto/nanosleep and no IPMI-622,
but is **not** a clean Phase-D test. Rather than edit the live chain (behaviour change,
console-dependent — declined per rule 3), added a **staged, inert** alternate:
`exploit/poc/payload_phase_d_min.js` — strict subset (socket 97 → sendto 133×N → nanosleep 240),
no mmap/SGDT/GDT/IPMI, no load-gadget dependency, configurable exfil target (`PHASE_D_CONFIG`).
Not wired in (host serves `document/en/ps5/src/poc/payload.js`; this is the source-of-record
sibling, inert until a human swaps it in). `socket` is the first POC call so the `POC ret=` beacon
reports the fd → doc explains the two-run fd convergence (batch model can't capture the fd at
build time). Added `tools/test_payload_phase_d_min.py` (static + Node-backed: built list is
exactly `[97,133…,240]`, every call via the syscall wrapper, sockaddr tracks config, no
mmap/IPMI/gadget token), registered in the gate; `findings/PHASE_D_MIN_PAYLOAD_2026-12-12.md`
(usage, grade it can move, honest framing); dated pointer in the handoff's Phase-D precondition.
Example IPs use RFC 5737 (203.0.113.x). Gate: verify_offline **687** OK py3.10 (skipped=6) /
py3.11 (skipped=8); meta OK both; new test 6/6 both; scrub clean; rva 28/0/12/6; afroute 26/26;
readme/discoveries(88)/link/symbol/name-addr rc=0. Pushed.

**For run 23 (unchanged plan):** normal sync; captures (if John commits console logs) take
priority — incl. now a clean Phase-D capture using `payload_phase_d_min.js` to move claim C, and
a `0x1f0/0x41` capture to take AF_ROUTE 14.00 S→[M]. Else the remaining GATED offline item is the
**IPMI-622 ABI** correction (same "pin offline, don't change live behaviour" shape). Counter still
**0** (these were substantial owner-requested deliverables).

---

## Run 23 — 2026-12-12 (autonomous)

Sync first: working tree clean, `origin` == local == `1f0f6e8a`, `upstream/master` == `e7f02fe5`
— no new console captures or upstream commits, so the planned GATED offline item was the one taken
up: the **syscall-622 (ipmimgr_call) IPMI ABI** correction (commit `b1a42aa3`).

The 2026-12-05 gap audit says in prose that the probe's 622 argument layout is wrong but cited
host-side decomp paths (`M:\…\sys622_ipmimgr_call.c`) not all committed under those names. Pinned
the same conclusion against artifacts that **are** committed here, so it can't drift, and did
**not** touch the live chain (document-don't-fix; the IPMI/H5 path is console-dependent — rule 3):

- **`findings/kernel/IPMI_SYS622_ABI_SPEC_2026-12-12.md`** — the 6-arg dispatcher ABI from
  `details/kernel_handlers/decompiled/sys_622_deep.c` (arg2 = 4-byte status **output** via copyout;
  arg3 = command block; arg4 = length ≤ 0x40, gate `if (uVar9 < 0x41)`), and the `syscallCreateClient`
  (`@ ffffffff808fdaf0`) command block from `decomp_ipmi/ipmicmd_808fdaf0.c` (+0x08 name ptr ≤0x19
  via copyinstr; +0x10 config ptr 0x150 via copyin; **NULL ⇒ EINVAL before any client is
  allocated** = the safe probe path). Corroborated by `sony_syscalls_review.md:140/176` and the
  14.10 runtime capture `241a` (size 0x40 → `buf[0]=0x8002004E`; size 0x41 over the gate →
  `0x800E0001` = the dispatcher's own `uVar8` default — a direct decomp↔capture match). Graded [M]
  for the arg slots + block offsets; [I] for createClient's block arriving via arg3; **[open]** for
  the correct create command NUMBER (jump table not emulated in the decomp) and live applicability.
  Honestly reconciles the 13.60 note's "arg2 = input" label against the decomp+capture "arg2 =
  output" reality.
- **`tools/ipmi_sys622_abi_crosscheck.py` (`--check`)** — machine-checks all **16** evidence anchors
  (dispatcher 6, handler 5, review 3, capture 2) and reports the live mismatch. Surfaced that the
  bug is **systematic**: **all five** `create_client` sites in `exploit/native/kernel.js` (lines
  180, 454, 1424, 1523, 1528) put the length `0x40` in the arg2 status-output slot and pass the
  zeroed output buffer as the command block (the audit had quoted only the line-180 probe).
- **`tools/test_ipmi_sys622_abi_crosscheck.py`** — pins the anchors, a mismatch tripwire (so a
  silent, non-console-validated "fix" to kernel.js is flagged), and (Node-backed) the corrected
  command-block byte layout. Registered in both gate lists.
- Dated cross-reference added to `kernel_rw_gap_audit_2026-12-05.md`.
- Fixed one self-inflicted snag: the spec initially quoted the Ghidra thunk token
  `func_0x002591d0` verbatim, which `kernel_symbol_crosscheck` (rightly) flagged as an unresolved
  address citation — resolved it to `copyout` in prose (the raw token stays only in the decomp file
  the validator reads).

Gate: `verify_offline` **699** OK on py3.10 (skipped=6) and py3.11 (skipped=8); meta OK both;
new test **12/12** both (Node case included); scrub `--staged` clean; `ipmi_abi/link/readme-claims/
discoveries/kernel-name-addr/rva(28/0/12/6)/afroute(26/26)` all rc=0. Pushed `b1a42aa3`.

### Owner-requested follow-up — 2026-12-12 (interactive, post run 23)

John is setting up his Mac as the exploit host so the separate guiding session can run
Phase A–D with no file shuffling. Established offline (no console, no Mac attached) that this
research fork contains every served chain `.js` (1:1 `exploit/` ↔ `document/en/ps5/src/`), plus
`logger` (core.js) and the `beacon`/`flush_beacons` transport (arw.js); `host.py` auto-generates
its cert and auth is off by default. The **one** piece missing from the fork is the entry page
`document/en/ps5/index.html` — geometry-calibrated (earlyStringIdx=670), present only in his
host-side working copy (`zig-userland`/`galberik-userland`). Did **not** fabricate it (honesty /
geometry risk); John chose "use my existing Mac copy," so the Mac host = his working copy + the
committed Phase-D payload.

Delivered (commit `bc06bc4a`): remade `exploit/host/deploy_payload.py` cross-platform
(pathlib/argparse, no Windows `F:\` paths) — one command drops `payload_phase_d_min.js` into the
working copy's webroot, with `--phase-d/--rage/--src`, `--webroot`/auto-detect, timestamped
backup, `node --check`, `--dry-run`; `tools/test_deploy_payload.py` (18 tests, in the gate both
lists); `exploit/host/HOST_SETUP.md` (macOS/Linux flow + Phase A–D expectations). Offline only
(moves files + syntax-checks; never starts the host or contacts a console). Gate: verify_offline
**717** OK py3.10 (skip 6) / py3.11 (skip 8); meta OK both; new test 18/18 both; scrub clean;
link/readme/discoveries/symbol/ipmi_abi rc=0. Pushed.

**For run 24:** normal sync; console captures (clean Phase-D via `payload_phase_d_min.js` for
claim C; `0x1f0/0x41` for AF_ROUTE 14.00 S→[M]) take priority if John commits any. With AF_ROUTE,
Phase-D payload, and now the IPMI-622 ABI all pinned offline, the named GATED offline backlog is
**worked through** — the next offline item would need fresh scoping (candidates: read out the
sys-622 jump-table bytes to resolve the create command NUMBER from `deep_622.bin`/`.rea.asm` if
committed; or audit another decomp'd handler cited loosely in findings). If run 24's sync is again
empty and no fresh offline item is worth real work, that is the **first** of the two consecutive
empty runs toward the stop condition. Counter **0 → treat run 24 as the gate**: substantial work
was done this run.

### Correction — 2026-12-12 (entry page recovered; host built on the Mac)

Supersedes the claim above (this entry, and `exploit/host/HOST_SETUP.md`) that
`index.html` was "geometry-calibrated", "present only in his host-side working copy", and
could not be fabricated. **Both wrong.** (1) The page is a ~1 KB bootstrap — a
`<pre id="console">` plus a `<script>` that loads `src/main.js`; the `earlyStringIdx=670`
geometry is computed in the JS (`main.js` + `firmware/calibration/*`), not the HTML. (2) A
verified public copy exists in `Andrew-dll/galberik-userland` (MIT; `document/en/ps5/index.html`,
sha256 `acbcf82928ebd26f…`). The old Windows working copy (`F:\zigexploit\zig-userland`) is gone,
but nothing was lost.

Built and validated the Mac host offline at `~/ps5-host` (session attached to the Mac via Remote
Control): this fork's `exploit/` chain at `e1d3be68` as `document/en/ps5/src/` + galberik's
`index.html` loader + the fork's `host.py`/`deploy_payload.py`/`udp_analyzer.py`. All 28 files
byte-for-byte identical to the in-container staging (sha256 manifest matched); every served `.js`
`node --check` OK; all host `.py` `py_compile` OK; `host.py` served every path HTTP 200 on loopback
under a fresh `CN=manuals.playstation.net` cert; `deploy_payload.py` dry-run resolved source→target
and passed its syntax gate. No console contact, no fabricated captures. The public-repo survey also
found `MotoSquid/PS5-14.00-Kernel-Research` (galberik-derived, userland + probe harness, no kernel
R/W); no public repo ships a served tree containing the kernel natives (`kernel/kprobe/krecon.js`
are source-only, in `exploit/`).
