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

### Next candidates

- `AGENT_PROMPT.md` / `AI_HANDOFF_PROMPT.md` still direct agents to CLAUDE.md
  for dead ends and the probe template, and AI_HANDOFF names an old repo URL.
  These are the maintainer's agent prompts, so propose rather than rewrite:
  point to `findings/DEAD_ENDS.md` and `CONTRIBUTING.md#writing-probes`.
- Claim-vs-capture cross-checks of recent findings against `details/`.
