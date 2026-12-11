<div align="center">

# PS5 Firmware 14.00 to 14.23 Jailbreak Research

**Open, evidence-graded research toward a tethered PlayStation 5 jailbreak on firmware 14.00 to 14.23.**

WebKit userland exploitation, kernel attack-surface analysis, and a reproducible probe-and-evidence workflow.

[![Firmware](https://img.shields.io/badge/firmware-14.00--14.23-00439C)](findings/state/STATE.md)
[![Milestone](https://img.shields.io/badge/milestone-~90%25-brightgreen)](findings/PROGRESS_AUDIT.md)
[![Code exec](https://img.shields.io/badge/code%20exec-proven%20on%20retail%2014.00-brightgreen)](findings/state/STATUS.md)
[![Kernel R/W](https://img.shields.io/badge/kernel%20R%2FW-in%20active%20development-orange)](findings/PROGRESS_AUDIT.md)
[![Offline tests](https://img.shields.io/badge/offline%20tests-passing-brightgreen)](tools/verify_offline.py)

</div>

---

## What is in this drop

Legend: **[PROVEN]** demonstrated on a real console, **[ANALYSIS]** designed or decompiled but not yet run on hardware, **[REPORTED]** asserted in notes or external, **[CLOSED]** tested and ruled out.

> [!NOTE]
> **Grades revised 2026-12-11.** Each claim below was re-checked against the raw
> console captures *committed to this repository*. A claim keeps **[PROVEN]**
> only when its raw beacons are in the tree, and is worded to what those beacons
> show. Claims whose raw captures were never committed, or whose counts the raw
> logs contradict, are now **[REPORTED]**. Per-claim evidence:
> [`findings/README_CLAIMS_AUDIT_2026-12-11.md`](findings/README_CLAIMS_AUDIT_2026-12-11.md);
> re-run with `python tools/readme_claims_audit.py --check`.

> [!TIP]
> **Per-stage proof-of-concept writeups are in [`POCs/`](POCs/).** Each documents one
> demonstrated stage of the chain — what it does, how it was produced, the exact in-repo
> evidence behind it, every claim graded `[M]`/`[R]`/`[I]`, and a plain "what it does **not**
> prove" section. They are deliberately conservative: nothing there claims kernel read/write
> or a jailbreak. Start at [`POCs/README.md`](POCs/README.md).

### Proven on retail hardware (raw captures committed)

- **[PROVEN] WebKit code execution on retail 14.00.** The chain pivots into a ROP chain that calls `getpid`, and each PID verdict pairs with a pivot result equal to that PID. Six fires in about 31 minutes on 2026-12-07 (19:32 to 20:04, 6 PID verdicts from 113 attempts; PIDs 91, 92, 175, 79, 80, 157), user agent `PlayStation 5/14.00`. Raw log: [`details/console-logs/beacons_20261207_192754.log`](details/console-logs/beacons_20261207_192754.log).
- **[PROVEN] FontFace UAF foothold on 14.10:** a 192-byte `ArrayBuffer` reclaims the freed `CSSFontFace`, and the engine writes two live heap pointers at `+0x58` and `+0x68` that script reads back ([`tools/browser_runner/beacon_logs/beacons_20261103_174125.log`](tools/browser_runner/beacon_logs/beacons_20261103_174125.log); firmware per the capture headers). Reclaim is not reliable: 4 of 12 attempts hit in that log, and 18/18 in one warm session (`beacons_20261104_113237.log`, no cold-boot test).
- **[PROVEN] In-process read of live vtable pointers on 14.00** via the CSS style-read oracle: 8 slots read on each of 3 ASLR slides at identical offsets ([`details/p818_fw1400_boundary_scan_20261118.txt`](details/p818_fw1400_boundary_scan_20261118.txt), a curated capture; firmware per its header). It reads mapped, readable regions (`.rodata` near the vtable pointer), not arbitrary addresses: libc `.text` and the GOT-transfer read fault.

### Reported, not backed by committed raw captures

These are documented in the notes, but the raw beacons that would show them are not in this repository, or the committed beacons contradict the stated counts. They may be real; they are not demonstrated here.

- **[REPORTED] Controlled return through a planted `CSSFontFaceSet` client vtable slot on 14.00.** The committed raw evidence is one `R2-RIP2-AFTER` beacon in a curated excerpt of a two-layer plant ([`details/p659_fw1400_weakhashset_decode_20261117.txt`](details/p659_fw1400_weakhashset_decode_20261117.txt)). The planted slot holds a real engine function pointer, not an attacker-chosen target. A 14.10 poison control fires the same beacon with every slot poisoned, so the beacon alone does not show the planted slot was called. The earlier "16 returns" and "8% to 50%" figures have no committed raw data, and STATE.md itself revises the rate to 22/100 boots.
- **[REPORTED] Native syscalls beyond `getpid` from the ROP chain on 14.00** (`shm_open`, `mmap` RW and RWX, `socket`, `sendto` with UDP exfil, `nanosleep`). No return values or UDP capture for these are committed. The RWX claim conflicts with the repository's own W^X findings. One chain-driven notification call returned 1 on 2026-11-30, in a log that records no firmware.
- **[REPORTED] KRECON through the ROP pivot on 14.10.** The cited run's capture is not committed, and the one committed pivot KRECON run (2026-11-30) errored on every probe. The kernel build string `r230171/releases/14.10 Sep 28 2026 02:18:33` is genuine: it is read with the ordinary unprivileged `kern.version` sysctl from the Lua entry, captured on 14.10 in [`details/phase1_identity_layout/04_kernel_surface_20261015_185213.txt`](details/phase1_identity_layout/04_kernel_surface_20261015_185213.txt). That is not a kernel memory read.
- **[REPORTED] Worker-thread hijack for concurrency on 14.00.** The only committed raw Worker run failed (`KRW_WORKER no_libkernel_base`). The notes describe redirecting a Worker's saved return address, but record no ROP chain executing through it.
- **[REPORTED] Deterministic ~4 KB heap reclaim at a known address on 14.00.** No raw capture of the reclaim is committed; the claim rests on [`findings/state/STATE.md`](findings/state/STATE.md) alone, with no run count.

### The exploit chain, shipped as runnable code

- The complete WebKit to userland chain lives in [`exploit/`](exploit/): the FontFace UAF and userland arbitrary read/write in [`exploit/webkit/arw.js`](exploit/webkit/arw.js), the native-call dispatch in [`exploit/native/call.js`](exploit/native/call.js), the ROP builder in [`exploit/native/rop.js`](exploit/native/rop.js), the staging allocator in [`exploit/native/arena.js`](exploit/native/arena.js), recon and probes in `boot.js`, `kprobe.js`, `krecon.js`, and the post-exploitation kernel payload in `kernel.js`.
- **Per-firmware WebKit gadget offsets, already calibrated** for 13.60, 14.00, and 14.10, with matching heap-geometry calibration files. The loader auto-selects by firmware. Adding a new firmware is one offsets file plus one calibration file.

### The kernel bug arsenal

- **[ANALYSIS] IPMI H5 double-free (lead target):** a disconnect versus connect race over syscall 622 frees a `ConnectRequest` while the connecting thread still holds a raw pointer to it. Neither command checks an auth ID. Full struct layout, zones, and a reclaim plan are in [`findings/kernel/ipmi_h5_exploitation_plan.md`](findings/kernel/ipmi_h5_exploitation_plan.md).
- **[ANALYSIS] AIO P9-2 race:** `aio_submit_cmd` (669) tears down a re-looked-up AIO group on its error path without a null or state check. See [`findings/kernel/aio_deep_analysis.md`](findings/kernel/aio_deep_analysis.md).
- **[ANALYSIS] sysctl OID kind-flip kernel R/W delivery:** flip one `oid_kind` byte to make a read-only OID writable, then redirect `oid_arg1`. A clean R/W mechanism waiting on a corruption primitive. See [`findings/kernel/sysctl_oid_krw_technique.md`](findings/kernel/sysctl_oid_krw_technique.md).
- **[CLOSED] honest negative results too:** the AIO 662 "double-free" was shown to be a double-STATUS, the Relapse `aio_multi_wait` race is lock-closed on 14.00, and 12+ FreeBSD CVEs were assessed and found blocked, dead, or unreachable. 80+ dead ends are documented with root causes so you do not waste weeks re-walking them.

### The raw corpus

- **4,050 probe files** in [`probes/`](probes/): 3,544 Lua, 402 HTML, and 97 JavaScript scripts that ran live against the console, grouped by phase.
- **417 decompiled kernel functions** in [`details/kernel-decomp/`](details/kernel-decomp/): 145 ioctl handlers, 130 IPMI handlers, and 70 syscall functions.
- **5,927 capture files** in [`details/`](details/), including 71 live beacon logs and the durable event history.
- **420+ findings documents** in [`findings/`](findings/) (369 top-level plus 52 dedicated kernel-analysis docs), each graded `[M]` measured, `[R]` reported, or `[I]` inferred.
- An **offline test suite** (`python tools/verify_offline.py`) that checks the tooling and offset data with no console attached.

### Hardware research

- **[REPORTED] A PS5 USB gadget** (Raspberry Pi Zero W) presenting a DualSense clone. The descriptor, the gadget tooling and any enumeration log are not in this repository, and the notes say the clone is not recognised by `scePadOpen` (`0x809B0003`).
- **[PROVEN] `/dev/hid` and `/dev/usbctl` open from the WebKit sandbox** (8 of 8 attempts each, [`details/console-logs/beacons_20261130_192516.log`](details/console-logs/beacons_20261130_192516.log)). The log records no firmware; the notes attribute this run to 14.00.
- **[ANALYSIS] Decompiled HID and USB driver dispatch** (`/dev/hid`, bluetooth HID, usb, usbc, usbdev).
- Honest scope: no PSVR, DualSense, or PS Link vulnerability is yet a working exploit. These are real R&D leads and negative results, documented as such.

## How you build your own from here

Everything above is yours to clone, read, run offline, and extend. The one thing this repo cannot hand you is a copyrighted firmware image. To derive offsets for a firmware or subsystem that is not already calibrated here, bring your **own** legally obtained dump and reverse-engineering tools and follow the documented steps.

1. Clone, run `python tools/verify_offline.py`, and read [`findings/state/STATE.md`](findings/state/STATE.md) then [`findings/INDEX.md`](findings/INDEX.md).
2. Start in the code at [`exploit/webkit/arw.js`](exploit/webkit/arw.js), then `native/call.js`, `rop.js`, and `kernel.js`.
3. Pick your kernel path from [`findings/kernel/`](findings/kernel/) and the 417 decompilations backing it.
4. Serve to your console on your LAN with `python exploit/host/host.py` and iterate.

> [!IMPORTANT]
> **Honest status.** Code execution (a ROP chain calling `getpid`) is proven on retail 14.00. Other native syscalls from the chain, and kernel recon through the ROP pivot, are reported in the notes but not backed by committed raw captures. **Kernel read/write is in active development and is not yet verified end to end on any retail firmware.** KASLR is not yet solved on retail 14.00: the read-only AF_ROUTE `RTA_AUTHOR` over-read leaks a per-boot *slide* (14.00 raw-byte-backed for one boot, grade S; the five-boot and absolute-slide claims are reporter-asserted), not an absolute base — usable addresses still need per-firmware RVAs the repo does not hold. (Corrected 2026-12-11: the bug patched in Sony build r229834 is the *distinct* PF_ROUTE stack overflow CVE-2026-3038, not this read-only over-read; see `findings/kernel/af_route_leak_status.md` and `findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md`.) The `kernel.js` payload is built from firmware diffing and bench work, not from a demonstrated retail kernel R/W. This is a research record and a head start, not a one-click jailbreak. A successful chain would be tethered only, because Secure Boot prevents persistence.

## Repository layout

| Path | Contents |
|------|----------|
| [`exploit/`](exploit/) | The exploit chain: `webkit/` (UAF to userland R/W), `native/` (ROP, native calls, kernel payload), `firmware/` (per-version offsets and calibration), `poc/`, `host/` (local-LAN serving). |
| [`probes/`](probes/) | Every probe script, grouped by type. Start at [`probes/INDEX.md`](probes/INDEX.md). |
| [`findings/`](findings/) | All written findings and audits. Start at [`findings/INDEX.md`](findings/INDEX.md); kernel analysis in [`findings/kernel/`](findings/kernel/); live project state in [`findings/state/`](findings/state/). |
| [`details/`](details/) | Raw dumped console data: result captures by type, `kernel-decomp/` decompilations, scrubbed `console-logs/`. |
| [`tools/`](tools/), [`tests/`](tests/) | Offline analysis and the verification harness. |

A fuller explanation of the workflow and conventions is in [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Research progress

<!-- RESEARCH_PROGRESS:START -->
## Research progress

[![14.10 evidence-weighted milestone estimate: 90/100](findings/images/research_progress.svg)](findings/PROGRESS_AUDIT.md)

**90/100 (~90%) on a subjective, evidence-weighted milestone rubric.** This is not a measured percentage of unknown exploit work, time remaining, or probability of success. **Kernel read/write is in active development on 14.10, not yet verified end to end on device.** Hypervisor bypass is excluded from this score.

| Milestone | Points earned / weight |
|---|---:|
| 14.10 research environment | 10/10 |
| Probe tooling and captured evidence | 10/10 |
| Target characterization | 15/15 |
| Kernel attack surface mapping | 10/10 |
| WebKit / JSC attack vector | 10/10 |
| Exploit infrastructure | 5/5 |
| Userland code execution / ROP toward syscall past CFI | 12/12 |
| Validated 14.10 kernel vulnerability | 8/10 |
| Demonstrated 14.10 kernel read/write | 6/10 |
| Repeatable complete kernel exploit | 4/8 |

Audited 2026-12-10. [Evidence and counting rules](findings/PROGRESS_AUDIT.md) · [Machine-readable rubric](findings/progress.json) · [Website](https://marwanmohamed.ca/researchps5#research-progress)

**Honesty note:** This is a self-assessed research milestone, not a probability of success. Kernel read/write is not yet verified end to end on a retail 14.10 console. 13.60 artifacts do not by themselves establish 14.10 exploitability.
<!-- RESEARCH_PROGRESS:END -->

## Contributing

Independent replication is the most valuable contribution. Please:

- bring **evidence**, a probe and the console capture it produced, and grade it (`[M]` measured, `[R]` reported, `[I]` inferred);
- keep contributions **scrubbed** of IPs, MACs, URLs, console identifiers, keys, and personal data (see the [scrub checklist](CONTRIBUTING.md#scrub-checklist); `python tools/scrub_check.py --staged` catches the machine-detectable part);
- keep the offline suite green (`python tools/verify_offline.py`).

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for details.

## Scope, safety and legal

This is **defensive and educational security research** into the PlayStation 5 platform: vulnerability analysis, reverse engineering, and exploit development for interoperability and homebrew, on the researcher's own consoles on an isolated LAN.

- No piracy, no DRM circumvention for copyright infringement, and nothing that targets other people's consoles or online services.
- A successful chain is **tethered only**, because Secure Boot prevents persistence.
- Use at your own risk. Modifying your console can brick it and voids warranties.

## Credits

Built on the work of the wider PS5 research scene. The userland code-execution technique and several offsets derive from public scene research (notably galberik's userland work); the implementation here is independent, and third-party-derived techniques keep their attribution in the relevant files. Thanks to every tester and contributor who ran a bench or a replication over the weeks this has been public.
