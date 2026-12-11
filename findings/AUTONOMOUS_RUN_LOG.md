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

### For John — decision needed

The repo's headline [PROVEN] section overstates several results versus the
committed raw evidence (above). I did the conservative thing: documented it,
made it mechanically checkable, and left the grades for you. Your call whether
to (a) downgrade the grades in the public README, (b) commit the missing raw
captures if they exist off-tree, or (c) raise it upstream (much of this predates
your fork). `tools/readme_claims_audit.py` gives the per-claim detail.

### Next candidates

- P2: extend the raw-capture audit to STATE.md / JAILBREAK_CHAIN_14_10.md /
  PS5-FW-14.10-Jailbreak-Status-Report.md headline sections.
- P3: exploit/ offset+calibration cross-check tool and a read of arw.js/rop.js.
- P5: cross-check findings/kernel/*.md against kernel-14.22-function-names.tsv.
- P6 (maintainer): AGENT_PROMPT.md / AI_HANDOFF_PROMPT.md still cite the
  gitignored CLAUDE.md.

### Next candidates

- `AGENT_PROMPT.md` / `AI_HANDOFF_PROMPT.md` still direct agents to CLAUDE.md
  for dead ends and the probe template, and AI_HANDOFF names an old repo URL.
  These are the maintainer's agent prompts, so propose rather than rewrite:
  point to `findings/DEAD_ENDS.md` and `CONTRIBUTING.md#writing-probes`.
- Claim-vs-capture cross-checks of recent findings against `details/`.
