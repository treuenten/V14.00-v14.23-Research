# Console Test Handoff — guided on-device testing (14.00 / 14.10)

**Date:** 2026-12-11 · **Updated 2026-12-12:** the AF_ROUTE firing-recipe spec is now pinned
offline (scaffolding list + T5 / Phase E below) — the guiding session no longer fetches reporter
bytes from an out-of-scope repo; applying it to the live code stays GATED.
**Purpose:** a self-contained brief for a **new session** to guide the repo owner (John)
through running the exploit chain on his **own** PS5 hardware and grading the results
honestly. Built entirely offline from the committed tree; every file:line in the Appendix
was hand-verified against the repo on 2026-12-11.

This brief sits on top of the existing scaffolding — it does not replace it:
- `findings/kernel/console_iteration_runbook_2026-12-04.md` — the live host/logging workflow (authoritative for *how to run and log*).
- `findings/kernel/console_test_plan_14.00.md` — older, **superseded/historical** (stale assumptions; do not follow its KASLR "100% / kbase 0xffffffffdb000000" claims).
- `POCs/06-webkit-codeexec-14.00.md` — the canonical "clean 14.00 run" beacon sequence.
- `findings/kernel/kernel_rw_gap_audit_2026-12-05.md` — the kernel read/write evidence gates.
- `findings/README_CLAIMS_AUDIT_2026-12-11.md` + `tools/readme_claims_audit.py` — the graded claim inventory this brief is prioritised from.
- `findings/AFROUTE_FIRING_RECIPE_SPEC_2026-12-12.md` + `tools/afroute_firing_recipe_crosscheck.py` — **[added 2026-12-12]** the AF_ROUTE firing-recipe request layout / over-read geometry / slide arithmetic, pinned offline with a gate test (26/26). Use this for Phase E instead of live-fetching reporter bytes.

---

## 0. For the guiding session — READ FIRST

**Your role is to guide, not to act.** John runs every action on his own console and host
machine. You never touch hardware, never open a network connection to a console, and
**never fabricate, assume, or "fill in" a capture or result**. You only interpret the
beacons/logs John pastes back.

**The grading rule is absolute (from `README.md:21-30`):**
- `[PROVEN]` / `[M]` — demonstrated on a real console **with the raw beacon log committed to this repo**.
- `[REPORTED]` / `[R]` — asserted in notes or by an external tester; **a live telemetry result with no committed capture is `[R]`, never `[M]`.**
- `[ANALYSIS]` / `[I]` — designed or decompiled, not run on hardware. `[S]` — second-hand with bytes.
- `[CLOSED]` — tested and ruled out.

So: **you do not upgrade any grade from a screenshot, a verbal report, or a UDP packet
John describes.** The only thing that upgrades a grade is a raw beacon log committed under
`details/console-logs/` (with its `LOG [+] Agent:` firmware line intact), handed to a later
offline session that re-runs `tools/readme_claims_audit.py` / `tools/discoveries_audit.py`
and edits the grade with a dated note. If John reports a result but has no committed log,
record it as `[R]` and tell him exactly which log to save.

**Safety discipline (from the runbook, `console_iteration_runbook_2026-12-04.md:44-52`):**
- Change **one** variable per run (geometry, calibration, POC batch, or beacon behaviour).
- Keep destructive race attempts and Debug-Settings flag writes **out of any first diagnostic run**.
- `logs/history/events.jsonl` is append-only evidence — never truncate it.
- Restart `host.py` after every source edit (snapshots are taken at server start).
- Do **not** infer kernel R/W from a PID verdict, a notification, a known image base, or a static race diagram.

---

## 1. Environment & layout reality (so the paths you give are correct)

The chain served to the console lives in **`exploit/`**, not in a `zig-userland/` directory:
`exploit/core.js`, `exploit/main.js`, `exploit/webkit/arw.js`, `exploit/native/*`,
`exploit/poc/payload.js`, `exploit/firmware/offsets/{13.60,14.00,14.10}.js` +
matching `exploit/firmware/calibration/*.js`. It is served by **`exploit/host/host.py`**.

Host CLI (verified against `exploit/host/host.py:447-459`):
- Direct LAN URL: `python exploit/host/host.py --log --port 8443 [--ip 192.168.x.x]`
- User's-Guide DNS-redirect route: `python exploit/host/host.py --log --port 443 --dns` (point the PS5 DNS at this PC's LAN IP).
- `--log` writes a human-readable beacon file; the server also writes durable `logs/history/events.jsonl` and snapshots the served JS per run for provenance.

**Caveat to tell John:** `console_iteration_runbook_2026-12-04.md` refers to his own
host-side working copy at `F:\zigexploit\zig-userland` with helper scripts
(`scripts/preflight.py`, `history.py`, `triage_run.py`, `record_observation.py`,
`compare_calibration.py`). **Those scripts are not in this committed repo** — this tree
ships only `exploit/host/{host.py, dns_server.py, udp_analyzer.py, deploy_payload.py,
set_memory_mode.py}`. Ask John which host copy he is running. The beacon *markers* below are
identical either way; only the orchestration scripts differ.

**Firmware is read from the user-agent**, not the capture tool: the `LOG [+] Agent:
...PlayStation 5/14.00...` beacon (`exploit/core.js:33,176`) is how firmware is recorded in
a capture. `main.js:82,89` hard-stops with `Offsets do not match firmware` if the served
offsets disagree with the UA — an expected guard, not a bug.

> **Correction 2026-12-12 (observed on 14.23, see §4 "Phase A outcome on 14.23").** That
> guard only fires when an offsets file for the UA's firmware *exists* but carries a different
> `OFFSETS.firmware`. On a firmware with **no** offsets file the loader never reaches it:
> `main.js:81` requests `src/firmware/offsets/<fw>.js`, the host answers `404`, and
> `load_script` rejects at `main.js:64` with `Failed to load script: …`. Also, the `Agent:`
> line is **not** host-visible on that path: `version.init()` logs it at `core.js:176`, but
> `logger` only forwards to the host when `beacon()` is defined (`core.js:31-35`), and
> `beacon()` is defined in `webkit/arw.js:1475`, which loads at `main.js:96` — after the
> offsets load that fails. The `404` request line is the only host-side firmware attribution.

**Offsets exist only for 13.60 / 14.00 / 14.10.** Code-exec is *proven* on 14.00. Testing
14.22/14.23 code-exec would first need a new offsets+calibration file pair (out of scope for
a guided run; it needs John's own legally-obtained dump).

---

## 2. How to read a run — beacon vocabulary & fast classification

Fast classification (from `console_iteration_runbook_2026-12-04.md:32-42`):

| Evidence | First interpretation | Next action |
|---|---|---|
| `page_load` but no `BOOT` | Page reached host; script load / browser exec failed before first beacon | Check auth, firmware request, host terminal, JS errors |
| No `page_load` or `BOOT` | Page did not reach host, or logging failed | Check LAN URL/DNS, TLS cert, host terminal |
| `BOOT` but no later stage | Early spray/setup | Compare `pairs`, `faceSpray`, calibration, snapshot hashes |
| PID `VERDICT` | **Userland code execution confirmed** | Inspect POC batch result tags; kernel R/W is separate |
| Kernel pointer-looking bytes | **Possible leak only** | Verify repeatability, canonical range, same-build anchor |
| A read succeeds | **Candidate** kernel read | Test a *known* value on the same build; write still unproven |
| A controlled write/readback succeeds | **Candidate** kernel write | Verify reversibility & stability before any flag work |

Marker glossary (all verified in source; see Appendix):

- `BOOT rev=...|pairs=800|faceSpray=300|...` — start of one attempt (`arw.js:636-639`).
- `ROUNDTRIP_GATE ...|exact=1` — forged-vtable/gadget shape matched (`boot.js:235`).
- `READER ...|restored=1` — module base read, state restored (`boot.js`; log `...192754.log:38`).
- `PC_PRE pass=N|mode=capture|pivot` + `SETTER_RETURN pass=N|returned=1` — the 3-pass arm sequence (`boot.js:412,417`).
- `PIVOT_POST pivot=0x..|result=0x<lo><hi>|delta=0` — **the getpid proof**: the result high dword must equal the PID (`boot.js:423`).
- `POC ret=0x..` / `POC not executed` — first POC-batch call after getpid (`boot.js:431`); `not executed` = sentinel untouched.
- `VERDICT <pid>` / `LOG [+] pid = <pid>` — success; an error token here (e.g. `EARLY_PLAN_GEOMETRY_DRIFT`, `STAGE_STOP`, `POC_ERR ...`) = chain reached the pivot but did not return a PID (`core.js:237`, `boot.js:406,440`).
- KASLR: `KRW_PHASE 7_kaslr`, `KRW_KASLR KPTR@0x..=0x..` (a kernel-text ptr found), `KRW_KASLR anchor_chkguard|slide=..|kbase=..|64k=true`, `KRW_KASLR KBASE=0x..|via=chkguard` (`kernel.js:1110,723,746,756`). **Absence of `KPTR@` = no leak.**
- R/W: `KRW_PROBE socket=/pipe_fds=/af_route=/thr_new=`, `KRW_IPV6 verify=/pattern=ok`, `KRW_PIPE upgrade_ok`, `KRW_DONE socket=..|..|kaslr=..`, `KRW_SKIP chain|pipe=..`, `KRW_JB verify_uid=0` (`kernel.js:163,277,313,329,408,419,3200,1153,1181,3329`).

**The one committed PROVEN reference** to compare a fresh run against is
`details/console-logs/beacons_20261207_192754.log`:
`BOOT → ROUNDTRIP_GATE ...exact=1 (:40) → PIVOT_POST ...result=0x0000005b00000000|delta=0 (:43) → VERDICT 91 (:49) → LOG [+] pid = 91 (:50)` — `0x5b = 91`, result-hi == PID.
Canonical clean chain (`POCs/06...:46`): `PACKED_SELF_READ → ROUNDTRIP_GATE exact=1 →
READER restored=1 → PIVOT_POST delta=0 → SETTER_RETURN pass=2 → VERDICT <pid>` + on-console notification.

---

## 3. Readiness tiers — what is honestly runnable (read before planning a session)

Not every route is in a runnable state in the committed tree. Be honest with John about which:

**Tier 1 — RUNNABLE NOW with committed code (re-confirm / extend / measure):**
- **T1 WebKit code-exec (getpid).** `[PROVEN]` on 14.00. Re-confirm on John's unit; extend to 14.10 (offsets exist).
- **T2 FontFace UAF cold-boot reclaim rate.** Settles the overstated claim G ("100% / 10 boots"). Probe `probes/phase13_webkit/p588d-forge-chain-oracle.html`.
- **T3 Canvas2D UAF bidirectional R/W, cold boots.** Probe `probes/phase13_webkit/p553-canvas-uaf-write-confirm.js`; POC `POCs/02`.

**Tier 2 — RUNNABLE but needs the POC batch populated and the capture committed:**
- **T4 Native syscalls beyond getpid** (claim C, currently REFUTED-as-PROVEN): `socket`/`sendto` UDP exfil / `nanosleep` via `exploit/poc/payload.js`, received by `exploit/host/udp_analyzer.py`. Note: the `mmap` RWX line conflicts with the repo's own W^X findings — a real upgrade needs the committed return value **and** evidence the RWX page executed (SGDT), not just a return.

**Tier 3 — NOT runnable as shipped; needs offline code reconstruction first (documented-not-fixed, John's rule):**
- **T5 AF_ROUTE KASLR leak.** The shipped `kernel_kaslr_leak` builds the **non-firing** request: `HDR_SIZE=92`, normal DST `sa_len=28`, `rtm_addrs=0x59` (D14, `EXPLOIT_CODE_REVIEW_2026-12-11.md:390-412`). Running it reproduces "no `KPTR@` → `kaslr=none`" (exactly what the one committed run `beacons_20261204_185302.log:1361` shows). The **firing recipe** is `HDR=0x98` (152), **oversized DST `sa_len=0x58`**, `rtm_addrs=0x41` (DST|AUTHOR only) — a behaviour-changing reconstruction (request layout **and** reply-decode offset **and** per-firmware RVAs) whose correctness itself needs console iteration. **Do not present a shipped-build "no kptr" as disproof of the leak.** **[update 2026-12-12]** The firing-recipe *spec* (request layout, over-read geometry, slide arithmetic) is now pinned offline in `findings/AFROUTE_FIRING_RECIPE_SPEC_2026-12-12.md`, gated by `tools/afroute_firing_recipe_crosscheck.py` (26/26) — so the reconstruction has an authoritative, self-contained reference. What is still **not** done (and stays console-gated) is applying it to the live `kernel_kaslr_leak`.
- **T6 Kernel R/W** (IPv6 pktopts / pipe-upgrade / IPMI H5 / AIO). All gates empty (`findings/kernel/kernel_rw_gap_audit_2026-12-05.md:12-13`). That audit also finds the committed `exploit/poc/payload.js` syscall-622 (IPMI) argument layout **wrong** and describes a corrected batch that has **never run**. Note: the audit's `kernel-exploits/…` and `scripts/…` paths refer to John's host-side copy (`F:\zigexploit`); in **this** repo those analysis docs live under `findings/kernel/`, and the staged `staged_ipmi_abi_probe.js` / `check_poc.js` are **not committed here**. In the one committed run, `native_call` probes returned `NATIVE_RETURN_ADDRESS` and the R/W chain was `KRW_SKIP`ped. These need offline work before a console run is meaningful.

**Implication:** a productive guided session today is Tiers 1–2. Tiers 3 are gated behind
offline code work; a later session should do that work (with repro + review, per John's rules)
before John spends console time on them.

---

## 4. Test phases

For each phase: **goal · preconditions · exact actions John performs · pre-registered
prediction · marker to capture · outcome → grade**. John runs; you interpret what he pastes.

### Phase A — Setup & connectivity sanity
1. John records the console's exact firmware and the LAN URL. Do not infer 14.00 offsets from the 14.22 ELF.
2. Start the host: `python exploit/host/host.py --log --port 8443 --ip <LAN_IP>` (or `--port 443 --dns` for the Guide route). Keep the terminal open.
3. Load the entrypoint in the PS5 browser. **The entrypoint path is `/document/en/ps5/`, not `/`** (direct LAN: `https://<LAN_IP>:8443/document/en/ps5/`; DNS route: open the User's Guide, which requests that path on `manuals.playstation.net`). *[corrected 2026-12-12]*
4. **Confirm connectivity before anything else:** the host terminal must show a `page_load`, then a `BOOT` beacon. If `page_load` but no `BOOT` → script-load/exec failure (check firmware request + JS errors). If neither → LAN/DNS/TLS problem.
5. **Confirm firmware:** the `LOG [+] Agent: ...PlayStation 5/<fw>...` line records it. This is the firmware every downstream grade will be attributed to. **On a firmware without an offsets file this line never reaches the host** — see the outcome note below.

#### Phase A outcome on 14.23 (2026-12-12) — *[added 2026-12-12]*

Run on the DNS route (`--port 443 --dns`), console at `192.168.1.102`, firmware 14.23 (no
offsets/calibration file in this tree). Raw host stdout:
`details/console-logs/phaseA_stdout_20261212_1224_fw14.23.txt`.

- **Observed, 4 page loads, identical each time:** `GET /document/en/ps5/ 200` →
  `src/main.js 200` → `src/core.js 200` → `src/firmware/offsets/14.23.js 404`. Nothing after
  the `404`: no `BOOT`, no `LOG`, no `Agent:` line.
- **Stop point:** `main.js:64` (`Failed to load script`), reached from the offsets load at
  `main.js:81`. It is **not** the `Offsets do not match firmware` throw at `main.js:83`; that
  string was the prediction in this brief and it was wrong for the no-offsets-file case.
- **What this shows:** LAN/DNS/TLS route works, the page and loader are served and executed
  on 14.23, and the loader refuses to proceed on an unsupported firmware. It shows nothing
  about any later stage on 14.23.
- **The capture was trimmed before commit:** the shell prompt, `sudo` invocation, password
  prompt, host banner and the three lines carrying local filesystem paths (16 lines in all) were removed from the
  top. No request line was altered.

**Grading decision (John) — resolved, see below.** §0 and §5 require a raw beacon log *with the
`LOG [+] Agent:` line intact*. This run cannot produce one. The firmware is attributed only by
the console's own request for `offsets/14.23.js` in host stdout. Options:
1. Accept host stdout with the `404` on `offsets/<fw>.js` as the raw Phase A record **for the
   unsupported-firmware guard result only**, and say so in §0/§5; or
2. Keep the rule as written and record this run as `[R]` (reported), with the log committed
   as supporting material only.

**Decided 2026-12-12 (John): Option 1.** Host stdout with the `404` on `offsets/14.23.js` is
accepted as the raw Phase A record, **for connectivity and unsupported-firmware guard
verification only**. No runtime or exploit grade changes, and no `DISCOVERIES.md` row has
been added. The `Agent:`-line rule in §0/§5 is unchanged for every other phase and for any
run on a firmware that has an offsets file.

**Phase lettering discrepancy — resolved, see below.** Two conventions are in
the tree:

| Letter | This brief (§4) | `exploit/host/HOST_SETUP.md:123-131` (run-side) |
|---|---|---|
| A | Setup & connectivity | page_load → asset GETs → Agent → first `BOOT` |
| B | WebKit code-exec re-confirm (T1) | `BOOT` → `ROUNDTRIP_GATE exact=1`, `READER restored=1` |
| C | Foothold reclaim rate across cold boots (T2/T3) | `PIVOT_POST` → `POC ret` → `VERDICT <PID>` |
| D | Native syscall batch + UDP exfil (T4) | socket fd → `PHASE_D_CONFIG` → UDP exfil |

A and D agree. The run-side B+C together are this brief's B, and this brief's C (cold-boot
reclaim rate) has no run-side letter.

**Decided 2026-12-12 (John): this brief's lettering (§4) is canonical.** The table above is
kept as the mapping to the run-side labels; `HOST_SETUP.md` has not been relettered, so read
its Phase B/C as sub-steps of this brief's Phase B.

### Phase B — WebKit code-exec re-confirm (T1)
- **Goal:** reproduce `[PROVEN]` getpid code-exec on John's own unit (and, if on 14.10, extend the grade to 14.10).
- **Preconditions:** Phase A green; calibration converged (calibration is **per-unit** — `POCs/06...:23` notes the committed `early_string_index/dash=670/673` differs from an external unit's `1510/1511`, so expect a convergence sweep).
- **Actions:** let the full chain run; collect repeated attempts.
- **Pre-registered prediction:** success path is `ROUNDTRIP_GATE exact=1 → PIVOT_POST delta=0 → SETTER_RETURN pass=2 → VERDICT <pid>` with the `PIVOT_POST` result **high dword equal to the PID** (structural invariant, `boot.js:391,423,440`).
- **Capture:** the full `--log` beacon file **with the `Agent:` line**.
- **Outcome → grade:** a committed log showing `PIVOT_POST result-hi == VERDICT PID` re-confirms `[PROVEN]` getpid code-exec for the captured firmware. On 14.10 it would extend the currently-14.00-only `[PROVEN]` code-exec grade to 14.10. Error-token-only runs confirm nothing beyond reaching the pivot.

### Phase C — Foothold reclaim rate across cold boots (T2 / T3)
- **Goal:** settle the overstated claim G — replace "100% / 10 boots" with a *measured cold* reclaim rate; optionally confirm Canvas2D R/W cold.
- **Actions (T2):** across **several genuine cold boots**, run `p588d-forge-chain-oracle.html`; record per-boot whether the reclaim hits.
- **Pre-registered prediction:** a clean reclaim shows `Q58=` and `Q68=` (two live heap pointers at `+0x58`/`+0x68`); a miss shows `P2:NO-HIT`. (`POCs/01...:37`; markers in `beacons_20261103_174125.log:46,48` and `beacons_20261104_051128.log:33`.) The warm "18/18" determinism is **not** a cold reclaim rate.
- **Outcome → grade:** a committed multi-cold-boot log with a real hits/boots count lets a later session reword claim G from "100%/10 boots" (PARTIAL/overstated) to the measured rate (and closes the p612 "Cold Boot Test: NOT YET DONE" gap). A rate < 100% does **not** disprove the primitive (already `[PROVEN]` for one warm log) — it just corrects the wording.
- **Actions (T3):** run `p553-canvas-uaf-write-confirm.js` cold; expect `TRIGGER ... same=false → CHANNEL-OK → WRITE-OK → ALIAS-FOUND → REVERSE-OK`. A committed cold run upgrades POC 02's bidirectional R/W from one-persisted-warm-run to cold-reproducible.

### Phase D — Native syscall batch + UDP exfil (T4)
- **Goal:** move claim C (REFUTED) toward `[PROVEN]` for whichever syscalls actually fire, and promote the many "live UDP exfil" rows in `DISCOVERIES.md` from `[REPORTED]`.
- **Preconditions:** a **populated, ABI-correct** `poc/payload.js` batch (socket/sendto/nanosleep are straightforward; **do not** include the broken IPMI-622 calls here — that is Tier 3). Run `udp_analyzer.py` on the host to receive datagrams. **[update 2026-12-12]** The *shipped* `payload.js` is the "RAGE" batch — it leads with mmap-RWX + SGDT + GDT gadgets before the syscalls, so as-is it is not a clean Phase-D test. A trimmed, inert drop-in exists: `exploit/poc/payload_phase_d_min.js` (socket/sendto/nanosleep only, configurable exfil target; see `findings/PHASE_D_MIN_PAYLOAD_2026-12-12.md`). Swap it into the served `document/en/ps5/src/poc/payload.js` for a clean run. `socket` is the first POC call, so the `POC ret=` beacon reports the socket fd — use it to set `fds` for a clean second run.
- **Actions:** run the chain; the batch executes through the pivot after getpid.
- **Pre-registered prediction:** `POC ret=0x..` **executed** (not the `0xdeadbeef` sentinel), and `udp_analyzer.py` actually receives the `sendto` burst to the configured host:port.
- **Outcome → grade:** a committed capture that shows **both** a logged return slot per call **and** the UDP datagrams received upgrades claim C from REFUTED to `[PROVEN]/[M]` for those specific syscalls — the single largest grade movement available. `mmap` RWX additionally requires the returned fixed RWX address **and** proof SGDT executed from it (and forces reconciling the W^X finding). A bare return of `1` (e.g. `notify`) is **not** proof.

### Phase E — (GATED) AF_ROUTE KASLR leak — only after the firing-recipe build
- **Do not run with shipped `kernel.js`** (it builds the non-firing request; see T5). First, an offline session must build the firing recipe (`HDR=0x98`, oversized DST `sa_len=0x58`, `rtm_addrs=0x41`) with a repro + review, per John's rules. **[update 2026-12-12]** The spec is now pinned offline — `findings/AFROUTE_FIRING_RECIPE_SPEC_2026-12-12.md` + `tools/afroute_firing_recipe_crosscheck.py` — so build from that (no `gh api` fetch needed); what remains is wiring it into the live code, which stays console-gated.
- **Then — goal:** move the 14.00 leak from grade S / `[R]` (boot A; the recipe's structural facts are now pinned offline, no network, in `afroute_firing_recipe_crosscheck.py`) to `[M]/[PROVEN]` with the **first committed console capture** of the firing recipe.
- **Actions:** run across **≥5 genuine cold boots**.
- **Pre-registered prediction** (`verify_1400_api.js:64-66`, `KASLR_OFFSETS_POINTERS_GUIDE.md:148-164`): kernel pointers land at reply offsets `+0x110/+0x138/+0x170/+0x180` with low16 `3db7/d910/c310/8650` identical across boots; each boot yields a different **page-aligned** slide; `KRW_KASLR KBASE=...|via=chkguard` with `(kbase & 0xFFFF)==0`. The `__stack_chk_guard` anchor is at unslid RVA `0x394C310` (low32 `0x83b5c310`, text base low32 `0x80210000`); the runtime derives `slide = leaked_ptr − unslid_guard`, `kbase = text_base + slide`, and uses `(kbase & 0xFFFF)==0` as the self-validation gate. The exact literals and derivation are in `exploit/native/kernel.js:729-763` and `kernel-recon/KASLR_OFFSETS_POINTERS_GUIDE.md:160-164`.
- **Outcome → grade:** one committed firing boot = `[M]/[PROVEN]` for that boot's per-boot slide leak; ≥5 committed cold boots with uniform low16 + consistent cross-site slide promotes the "five-boot reproducibility / page-aligned slide" claim from `[R]` to `[M]`. It does **not** give kernel R/W, does **not** give an absolute base (still needs per-firmware RVAs the repo does not hold), and remains distinct from CVE-2026-3038.

### Phase F — (GATED) Kernel read / kernel write — only after T6 code work
- **Preconditions:** `native_call` reaches kernel syscalls (not `NATIVE_RETURN_ADDRESS`); the IPMI-622 ABI is corrected (the corrected argument layout described in `findings/kernel/kernel_rw_gap_audit_2026-12-05.md:28-32`, validated offline — the staged `.js` lives in John's host copy, not this tree); a known same-build kernel value is chosen as a read target.
- **Kernel-read gate** (`kernel_rw_gap_audit:12`): a `KREAD_TEST` beacon returning a **known** same-build kernel value (e.g. the `kern.version` string `r230171/...14.10...` per `KRECON-14.10-RESULTS.md:20-27`) upgrades "Kernel read" from empty to `[M]`. A read alone is only a **candidate** until a known value matches (`console_iteration_runbook...:41`).
- **Kernel-write gate** (`kernel_rw_gap_audit:13`): a `KWRITE_TEST` write-then-**reversible**-readback upgrades "Kernel write" to `[M]`. Verify reversibility and stability **before** any Debug-Settings flag work. The sysctl OID kind-flip read-back gate (`OFFSETS_14.22_AND_1400_PORT.md:158`) pre-registers: `oid_kind` must read `0x80048002` before flipping, and the prologue must read `31 C0 C3` before any patch.
- `KRW_JB verify_uid=0` (ucred readback) is the end-to-end confirmation — and only with the raw log committed.

---

## 5. Capturing & committing results (the only path to a grade upgrade)

For every run John keeps:
1. Save the raw `--log` beacon file as `details/console-logs/beacons_<YYYYMMDD>_<HHMMSS>.log`, **with the `LOG [+] Agent:` firmware line intact**. (Unsupported-firmware runs cannot emit that line — for those, host stdout showing the `404` on `offsets/<fw>.js` is accepted for Phase A connectivity/guard verification only, see §4 "Phase A outcome on 14.23".)
2. For Phase D, also save the `udp_analyzer.py` output / pcap.
3. Record the screen observation (notification / OOM dialog / reload / freeze / restart) — a notification proves only that the relevant userland path was reached.
4. Preserve `logs/history/events.jsonl` (append-only).

Then hand the committed logs to a later **offline** session. That session:
- adds/updates the row in `findings/state/DISCOVERIES.md` (new runtime rows need a `tools/discoveries_audit.py` entry + tag),
- re-runs `python tools/readme_claims_audit.py --check` and `python tools/discoveries_audit.py --check`,
- edits the affected grade in `README.md` / the POC / the finding **with a dated note**, never silently.

**No grade moves without a committed log.** A result John only described stays `[R]`.

---

## 6. Pre-registered predictions (gradeable; verified citations)

| # | Prediction | Source |
|---|---|---|
| 1 | getpid run: `PIVOT_POST` result-hi == `VERDICT` PID | `exploit/native/boot.js:391,423,440` |
| 2 | Clean 14.00 chain: `PACKED_SELF_READ → ROUNDTRIP_GATE exact=1 → READER restored=1 → PIVOT_POST delta=0 → SETTER_RETURN pass=2 → VERDICT` | `POCs/06-webkit-codeexec-14.00.md:46` |
| 3 | FontFace reclaim: `Q58=`/`Q68=` on hit; `P2:NO-HIT` on miss; qwords at `+0x58`/`+0x68` | `POCs/01-fontface-uaf-heap-leak.md:37` |
| 4 | Canvas2D: `TRIGGER same=false → CHANNEL-OK → WRITE-OK → ALIAS-FOUND → REVERSE-OK` | `probes/phase13_webkit/p553-canvas-uaf-write-confirm.js:63-205` |
| 5 | KASLR (firing recipe): low16 `3db7/d910/c310/8650` at reply `+0x110/+0x138/+0x170/+0x180`; per-boot 64 KiB-aligned slide; `(kbase & 0xFFFF)==0` | `tools/tests/verify_1400_api.js:64-66`; `KASLR_OFFSETS_POINTERS_GUIDE.md:148-164`; `exploit/native/kernel.js:735` |
| 6 | Phase-1 probe `thr_new` → if `0`, threads work (enables H5 race) | `findings/kernel/console_test_plan_14.00.md:18` |
| 7 | Kernel read sanity string: `version = r230171/releases/14.10 ...` (14.10) / `r230580/...14.22...` (14.22) | `findings/state/KRECON-14.10-RESULTS.md:20-27` |
| 8 | sysctl OID kind-flip gate: `oid_kind` reads `0x80048002` before flip; prologue reads `31 C0 C3` before patch | `kernel-recon/OFFSETS_14.22_AND_1400_PORT.md:158` |

---

## 7. What a console run **cannot** upgrade (set expectations)

- `delivery_completeness` stays **UNKNOWN** by design (`tools/browser_runner/README.md:169`); provenance hashes do **not** authenticate firmware/console/boot (`:285`) — firmware is graded from the captured UA.
- The 14.22 kernel globals stay `[I]/[ANALYSIS]` (static-ELF inference) until a kernel **read** confirms a specific global at its predicted slid address.
- The AF_ROUTE result stays a **read-only per-boot slide** — not kernel R/W, not an absolute base, distinct from CVE-2026-3038.
- A PID verdict, a notification, a known image base, or a static race diagram is **not** kernel R/W.

---

## Appendix — verified source map

Infra / entrypoint: `exploit/host/host.py:447-459` (CLI), `exploit/main.js:73-102` (loader + firmware guard),
`exploit/core.js:33,176` (UA→firmware), `exploit/core.js:234-239` (`VERDICT`/settle),
`exploit/webkit/arw.js:636-639` (`BOOT`), `exploit/host/udp_analyzer.py` (UDP receiver).

Native exec: `exploit/native/boot.js:235` (`ROUNDTRIP_GATE`), `:391` (getpid call), `:412,417`
(`PC_PRE`/`SETTER_RETURN`), `:421-431` (`PIVOT_POST`/`POC`), `:440` (`verdict`);
`exploit/native/call.js:36,84,86` (is_code / `NATIVE_RET` / `NATIVE_RETURN_ADDRESS`).
Committed PROVEN log: `details/console-logs/beacons_20261207_192754.log:40,43,45,49,50`.

Foothold: `probes/phase13_webkit/p588d-forge-chain-oracle.html` (FontFace),
`probes/phase13_webkit/p553-canvas-uaf-write-confirm.js:63-205` (Canvas2D);
`tools/browser_runner/beacon_logs/beacons_20261103_174125.log:46,48` (`Q58`/`Q68`),
`beacons_20261104_051128.log:33` (`P2:NO-HIT`); `POCs/01`, `POCs/02`.

KASLR / kernel R/W: `exploit/native/kernel.js:1110,163,277,313,329,408,419,723,746,756,1153,1181,3200,3329`;
`findings/EXPLOIT_CODE_REVIEW_2026-12-11.md:390-412` (D14 non-firing vs firing recipe);
`findings/kernel/kernel_rw_gap_audit_2026-12-05.md:12-13` (read/write gates);
`details/console-logs/beacons_20261204_185302.log:1361` (`kaslr=none` committed failure);
`findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md` (grade S boot A);
`findings/AFROUTE_FIRING_RECIPE_SPEC_2026-12-12.md` + `tools/afroute_firing_recipe_crosscheck.py` (firing-recipe spec pinned offline);
`kernel-recon/KASLR_OFFSETS_POINTERS_GUIDE.md:148-164`.

Grades / inventory: `README.md:21-30,39-53,62-64,91-92`;
`findings/README_CLAIMS_AUDIT_2026-12-11.md`; `tools/readme_claims_audit.py`;
`findings/ISSUE_305_284_VERIFICATION_CHECKLIST_2026-12-01.md`.

Workflow: `findings/kernel/console_iteration_runbook_2026-12-04.md` (authoritative host/logging).
