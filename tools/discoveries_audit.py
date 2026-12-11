#!/usr/bin/env python3
"""Audit the runtime rows of findings/state/DISCOVERIES.md against raw captures.

DISCOVERIES.md calls itself a list of PROVEN facts ("do not re-investigate").
Many rows state what the console did ("live UDP data", "live notification",
"live test", "collab"). This tool checks each such row against the raw
evidence committed to the tree (the beacon logs and ``events.jsonl`` in
``details/console-logs/``, plus everything else under ``details/`` and
``evidence/``), not against the docs that restate it.

Every runtime row must carry exactly one entry in ``AUDIT`` below and a
matching dated tag in the row itself, for example ``[PARTIAL 2026-12-11]``.
Each entry pins the raw facts its verdict rests on; ``--check`` fails if a
pinned fact stops holding, if a row loses or changes its tag, or if a new
runtime row is added without an audit entry.

Offline and read-only: no console is contacted and nothing is written.

Usage::

    python tools/discoveries_audit.py             # verdict table
    python tools/discoveries_audit.py --markdown  # table for the audit doc
    python tools/discoveries_audit.py --check     # exit 1 on any drift

Verdicts:

  PROVEN        the committed raw capture shows what the row says
  PARTIAL       the capture backs part of the row; the note names the part
                that is not backed or is overstated
  CONTRADICTED  the committed captures show something different
  REPORTED      no committed raw capture backs the row (UDP payloads,
                notification text and collaborator results were never
                committed); it may be true, but it is not proven here

The write-up is ``findings/DISCOVERIES_AUDIT_2026-12-11.md``.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
import re
import subprocess
import sys
from typing import Callable, Iterator

ROOT = Path(__file__).resolve().parent.parent
DISCOVERIES = ROOT / "findings" / "state" / "DISCOVERIES.md"
CONSOLE_LOGS = ROOT / "details" / "console-logs"
RAW_DIRS = ("details", "evidence")
AUDIT_DATE = "2026-12-11"
VERDICTS = ("PROVEN", "PARTIAL", "CONTRADICTED", "REPORTED")

BEACON_LINE = re.compile(r"^\[(\d\d:\d\d:\d\d)\] (\S+) ?(.*)$")
# A Source cell that claims a console result.
RUNTIME_SOURCE = re.compile(
    r"\blive\b|notification|\bUDP\b|stage results|\bcollab\b|on console|\bPIDs? \d",
    re.IGNORECASE,
)
TAG = re.compile(r"\[(" + "|".join(VERDICTS) + r") (\d{4}-\d\d-\d\d)\b[^\]]*\]")


# --------------------------------------------------------------------------
# DISCOVERIES.md parsing


@dataclass(frozen=True)
class Row:
    line: int
    section: str
    fact: str
    source: str

    @property
    def runtime(self) -> bool:
        return bool(RUNTIME_SOURCE.search(self.source))

    @property
    def tag(self) -> tuple[str, str] | None:
        match = TAG.search(self.fact)
        return (match.group(1), match.group(2)) if match else None


def _cells(line: str) -> list[str]:
    # Split on pipes that are not escaped as "\|".
    body = line.strip()[1:-1]
    return [cell.strip() for cell in re.split(r"(?<!\\)\|", body)]


def rows(path: Path = DISCOVERIES) -> list[Row]:
    """Every table row of DISCOVERIES.md whose table has a Source column."""
    out: list[Row] = []
    section = ""
    source_col: int | None = None
    lines = path.read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, 1):
        if line.startswith("#"):
            section = line.lstrip("#").strip()
            source_col = None
            continue
        if not line.startswith("|"):
            source_col = None
            continue
        cells = _cells(line)
        if source_col is None:
            # Header row (the separator row follows it).
            names = [cell.lower() for cell in cells]
            source_col = names.index("source") if "source" in names else -1
            continue
        if source_col < 0 or set("".join(cells)) <= set("-: "):
            continue
        if len(cells) > source_col:
            out.append(Row(number, section, cells[0], cells[source_col]))
    return out


# --------------------------------------------------------------------------
# Raw evidence helpers


def _strip(raw: str) -> str:
    return raw.rstrip("\r\n")


@lru_cache(maxsize=None)
def _log_lines(name: str) -> tuple[str, ...]:
    path = CONSOLE_LOGS / name
    with path.open(encoding="utf-8", errors="replace") as handle:
        return tuple(_strip(raw) for raw in handle)


def _logs(pattern: str) -> list[str]:
    return sorted(path.name for path in CONSOLE_LOGS.glob(pattern))


Check = Callable[[], tuple[bool, str]]


def has(log: str, regex: str, minimum: int = 1) -> Check:
    """At least ``minimum`` lines of ``log`` (a glob) match ``regex``."""
    compiled = re.compile(regex)

    def check() -> tuple[bool, str]:
        names = _logs(log)
        hits = sum(1 for name in names for text in _log_lines(name) if compiled.search(text))
        where = names[0] if len(names) == 1 else f"{log} ({len(names)} logs)"
        return hits >= minimum, f"{where}: {hits} line(s) match /{regex}/"

    return check


def lacks(log: str, regex: str) -> Check:
    """No line of ``log`` (a glob) matches ``regex``; the glob must match files."""
    compiled = re.compile(regex)

    def check() -> tuple[bool, str]:
        names = _logs(log)
        hits = sum(1 for name in names for text in _log_lines(name) if compiled.search(text))
        return bool(names) and hits == 0, f"{log} ({len(names)} logs): {hits} line(s) match /{regex}/"

    return check


@lru_cache(maxsize=None)
def _raw_files() -> tuple[Path, ...]:
    try:
        listed = subprocess.run(
            ["git", "ls-files", "-z", "--", *RAW_DIRS],
            cwd=ROOT, check=True, capture_output=True,
        ).stdout.decode("utf-8", "replace").split("\0")
        return tuple(ROOT / name for name in listed if name)
    except (OSError, subprocess.CalledProcessError):
        return tuple(p for d in RAW_DIRS for p in (ROOT / d).rglob("*") if p.is_file())


def _git_grep(literal: str) -> list[str] | None:
    """Tracked raw files containing ``literal`` (any case); None without git."""
    try:
        done = subprocess.run(
            ["git", "grep", "-l", "-i", "-F", "-e", literal, "--", *RAW_DIRS],
            cwd=ROOT, capture_output=True,
        )
    except OSError:
        return None
    if done.returncode not in (0, 1):
        return None
    return [line for line in done.stdout.decode("utf-8", "replace").splitlines() if line]


def absent(literal: str) -> Check:
    """No raw capture under details/ or evidence/ contains ``literal`` (any case)."""
    needle = literal.lower().encode()

    def check() -> tuple[bool, str]:
        found = _git_grep(literal)
        if found is None:
            found = []
            for path in _raw_files():
                try:
                    if needle in path.read_bytes().lower():
                        found.append(path.relative_to(ROOT).as_posix())
                except OSError:
                    continue
        detail = f"'{literal}' in {len(found)} raw capture(s)"
        if found:
            detail += ": " + ", ".join(found[:3])
        return not found, detail

    return check


def in_file(relpath: str, literal: str) -> Check:
    def check() -> tuple[bool, str]:
        text = (ROOT / relpath).read_text(encoding="utf-8", errors="replace")
        return literal in text, f"{relpath} contains '{literal}'"

    return check


# --------------------------------------------------------------------------
# Boot sessions: BOOT beacon -> following WINNER / numeric VERDICT beacons


@dataclass
class Boot:
    log: str
    config: dict[str, str]
    winners: list[dict[str, str]] = field(default_factory=list)
    pid: bool = False

    @property
    def orientation(self) -> str:
        s = int(self.config.get("earlyStringIdx", 0))
        d = int(self.config.get("earlyDashIdx", 0))
        return "string>dash" if s > d else ("string<dash" if s < d else "equal")


def _kv(rest: str) -> dict[str, str]:
    return dict(part.split("=", 1) for part in rest.split("|") if "=" in part)


@lru_cache(maxsize=None)
def boots(pattern: str = "beacons_2026120[1-7]_*.log") -> tuple[Boot, ...]:
    """Split the logs into boots. Beacons can arrive out of order, so a
    verdict is credited to the latest BOOT logged before it: an approximation
    that can only move a PID between neighbouring boots of one log."""
    out: list[Boot] = []
    for name in _logs(pattern):
        current: Boot | None = None
        for text in _log_lines(name):
            match = BEACON_LINE.match(text)
            if not match:
                continue
            _, tag, rest = match.groups()
            if tag == "BOOT":
                current = Boot(name, _kv(rest))
                out.append(current)
            elif current is None:
                continue
            elif tag == "WINNER":
                current.winners.append(_kv(rest))
            elif tag == "VERDICT" and rest.isdigit():
                current.pid = True
    return tuple(out)


def calibration_orientation() -> Check:
    """Row 'swap early_string/early_dash': PID verdicts by orientation."""

    def check() -> tuple[bool, str]:
        swapped = [b for b in boots() if b.orientation == "string>dash"]
        normal = [b for b in boots() if b.orientation == "string<dash"]
        s_pid = sum(b.pid for b in swapped)
        n_pid = sum(b.pid for b in normal)
        detail = (f"Dec 1-7 logs: string>dash (swapped) {s_pid} PID / {len(swapped)} boots; "
                  f"string<dash {n_pid} PID / {len(normal)} boots")
        return s_pid == 0 and len(swapped) >= 80 and n_pid >= 200, detail

    return check


def config_pids(pairs: str, faces: str, string: str, dash: str, minimum: int) -> Check:
    def check() -> tuple[bool, str]:
        match = [b for b in boots()
                 if (b.config.get("pairs"), b.config.get("faceSpray"),
                     b.config.get("earlyStringIdx"), b.config.get("earlyDashIdx"))
                 == (pairs, faces, string, dash)]
        pid = sum(b.pid for b in match)
        return pid >= minimum, (f"pairs={pairs} faceSpray={faces} early={string}/{dash}: "
                                f"{pid} PID / {len(match)} boots (Dec 1-7)")

    return check


def four_hundred_pair_mode() -> Check:
    def check() -> tuple[bool, str]:
        match = [b for b in boots() if b.config.get("pairs") == "400"]
        by_cal: dict[str, set[str]] = {}
        for b in match:
            key = f"{b.config.get('earlyStringIdx')}/{b.config.get('earlyDashIdx')}"
            for w in b.winners[:1]:
                by_cal.setdefault(key, set()).add(f"{w.get('stringIdx')}/{w.get('dashIdx')}")
        pid = sum(b.pid for b in match)
        shown = "; ".join(f"early {k} -> WINNER {', '.join(sorted(v))}" for k, v in sorted(by_cal.items()))
        ok = (pid == 0 and len(match) >= 20 and "342/344" in by_cal.get("335/337", set())
              and "349/351" in by_cal.get("342/344", set()))
        return ok, f"pairs=400: {pid} PID / {len(match)} boots; {shown}"

    return check


# --------------------------------------------------------------------------
# The audit: one entry per runtime row (key = unique substring of the fact)


@dataclass(frozen=True)
class Entry:
    key: str
    verdict: str
    note: str
    checks: tuple[Check, ...] = ()


UDP = "the result travelled by UDP or stage dump, and no UDP/stage capture is committed"
NOTE_NOTIF = "the result is a console notification; its text is not in any committed capture"
LIVE_TEST = "no committed capture of this live test"
COLLAB = "collaborator report; no committed capture"

L1204 = "beacons_20261204_185302.log"

AUDIT: tuple[Entry, ...] = (
    # ---- Live 14.00 runtime facts
    Entry("Batch model (poc_run", "PARTIAL",
          "No PID verdict is in the committed 12-01 logs; PIDs 83 and 92 appear on 12-05 "
          "(beacons_20261205_075040.log), so the batch model did fire, on a later date.",
          (lacks("beacons_20261201_*.log", r"\] VERDICT \d+$"),
           has("beacons_20261205_075040.log", r"\] VERDICT 83$"),
           has("beacons_20261205_075040.log", r"\] VERDICT 92$"))),
    Entry("interactive channel", "REPORTED",
          "events.jsonl records beacons, page loads and firmware requests only; no poll or "
          "result-POST events, so '0 result POSTs / 88 polls' cannot be recounted."),
    Entry("NO per-syscall sandbox filter", "REPORTED", UDP),
    Entry("601 mdbg_service cmd0", "REPORTED", UDP),
    Entry("615 get_resident_fmem_count", "REPORTED", UDP),
    Entry("643 set_chicken_switches", "REPORTED", UDP),
    Entry("socket(AF_ROUTE=17, SOCK_RAW=3, 0)", "PROVEN",
          "PROBE_R route_socket=0x10 and kaslr_socket=0x10 (12-04).",
          (has(L1204, r"PROBE_R route_socket=0x0+10$", 2),)),
    Entry("rt_msghdr layout", "PARTIAL",
          "The logs show write() going from -1 to success, but the success value is 380 "
          "(0x17c), not 496.",
          (has(L1204, r"PROBE_R route_write=0xf{16}$"),
           has(L1204, r"PROBE_R route_write=0x0+17c$"))),
    Entry("RTM_GET reply is REBUILT", "PARTIAL",
          "The 200-byte (0xc8) reply length is logged; that run's reply bytes were not dumped, "
          "so 'addrs=7' and 'no kptr' are not shown. The 272-byte replies that were dumped "
          "(rtm_addrs=0x37) carry no RTA_AUTHOR.",
          (has(L1204, r"PROBE_R route_recv=0x0+c8$"),)),
    Entry("RTM_GET reply delivered via deferred NETISR", "PARTIAL",
          "recv -1 then 0xc8 is logged, but in the -1 run loopback, rcvtimeo and write also "
          "returned -1, so the -1 is not shown to be EAGAIN.",
          (has(L1204, r"PROBE_R route_recv=0xf{16}$"),
           has(L1204, r"PROBE_R route_rcvtimeo=0xf{16}$"),
           has(L1204, r"PROBE_R route_recv=0x0+c8$"))),
    Entry("read_memory (CSS oracle", "PROVEN",
          "READER beacons (module base read back, restored=1) recur through the 12-04 and "
          "12-05 runs that reached PID verdicts.",
          (has("beacons_20261204_*.log", r"\] READER .*module=0x0*8[0-9a-f]+\|.*restored=1", 100),)),
    Entry("`kernel.js` loads and runs via dynamic XHR+eval", "PROVEN",
          "KERNEL loaded/chain_start at 20:08:22, chain_done 20:08:23; KRW_PROBE *_err="
          "NATIVE_RETURN_ADDRESS.",
          (has(L1204, r"^\[20:08:22\] KERNEL loaded$"),
           has(L1204, r"^\[20:08:23\] KERNEL chain_done$"),
           has("beacons_20261204_*.log", r"KRW_PROBE \w+_err=NATIVE_RETURN_ADDRESS$", 100))),
    Entry("native_call CANNOT re-trigger after pivot", "PROVEN",
          "Observation backed: 11 KRW_DONE beacons with every probe -1. Why the setter "
          "cannot fire again is the row's inference.",
          (has("beacons_20261204_*.log", r"KRW_DONE socket=-1\|.*\|kaslr=none\|", 11),)),
    Entry("kernel.js in initial load (main.js) shifts WINNER", "PARTIAL",
          "WINNER idx=34 and idx=38 occur on 12-04, but the beacons do not record whether "
          "kernel.js was in the initial load, so the cause is not shown.",
          (has("beacons_20261204_*.log", r"\] WINNER idx=34\|"),
           has("beacons_20261204_*.log", r"\] WINNER idx=38\|"))),
    Entry("thr_new(NULL,0) crashes the ROP chain", "REPORTED", NOTE_NOTIF,
          (absent("all probes ok"),)),
    Entry("Socket fd = 16 on PS5 WebProcess", "PARTIAL",
          "fd 16 is logged (kaslr_socket=0x10); 'closing fds 5-15 crashes' is not.",
          (has(L1204, r"PROBE_R kaslr_socket=0x0+10$", 4),)),
    Entry("ROP chain probes confirmed working", "PARTIAL",
          "Only the AF_ROUTE socket (fd 16) is in the beacons; the other probes rest on an "
          "'all probes ok' notification that is not committed.",
          (has(L1204, r"PROBE_R kaslr_socket=0x0+10$"), absent("all probes ok"))),
    Entry("Route socket RTM_GET round-trip works", "PROVEN",
          "write 0x37c (892), recv 0x110 (272); the HEXDUMP words read rtm_msglen=0x110, "
          "version 5, type 4, rtm_addrs=0x37 and the interface name 'wlan'.",
          (has(L1204, r"PROBE_R kaslr_write=0x0+37c$"),
           has(L1204, r"PROBE_R kaslr_recv1=0x0+110$"),
           has(L1204, r"HEXDUMP kaslr_reply2?\+0x3c\|04050110[0-9a-f]{16}00000037"),
           has(L1204, r"HEXDUMP kaslr_reply2?\+0xfc\|[0-9a-f]{32}6e616c77"))),
    Entry("KASLR via AUTHOR reflection", "REPORTED",
          "Graded S in the row itself: the 14.00 raw bytes are in issue #357's comment, "
          "verified offline in findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md, not a "
          "capture committed here. The committed 12-04 replies (rtm_addrs=0x37) reflect no "
          "AUTHOR, which matches the row's 'recipe dead'.",
          (in_file("findings/ISSUE_357_1400_RTM_GET_VERDICT_2026-12-11.md", "grade S"),)),
    Entry("UDP exfiltration from ROP chain WORKS", "REPORTED",
          "udp_listen.py is committed; no datagram it received is."),
    Entry("kern.proc.auxv (KERN_PROC_AUXV=36)", "REPORTED", UDP),
    Entry("kern.proc.vmmap (KERN_PROC_VMMAP=35)", "REPORTED", UDP),
    Entry("mincore(0x7ffffffff000) BLOCKED", "REPORTED", UDP),
    Entry("CSS setter return address = 0x10004fc130", "PROVEN",
          "PIVOT_SAVE c1=...|ret=0x00000010004fc130 (12-04).",
          (has(L1204, r"PIVOT_SAVE c1=0x[0-9a-f]+\|ret=0x00000010004fc130$"),)),
    Entry("Calibration fix: swap early_string/early_dash", "CONTRADICTED",
          "Every committed Dec 1-7 boot with the swapped orientation (earlyStringIdx > "
          "earlyDashIdx, e.g. 1510/1509) ended without a PID verdict, while the unswapped "
          "orientation produced all of them (1509/1510 included). The data favour the "
          "original order.",
          (calibration_orientation(),)),
    Entry("kern.usrstack (MIB {1,33}) WORKS", "REPORTED", UDP),
    Entry("kern.proc.sigtramp (41)", "REPORTED", UDP),
    Entry("kern.proc.pathname (12), osrel (40), kstack (43)", "REPORTED", UDP),
    Entry("WebKit .text section is EXECUTE-ONLY", "REPORTED", UDP),
    Entry("thr_new (455) BLOCKED even with valid params", "REPORTED", LIVE_TEST),
    Entry("nanosleep (240) WORKS", "REPORTED", UDP),
    Entry("300/800 spray (FACE/PAIR)", "PARTIAL",
          "This configuration did reach PID verdicts, but its recorded calibration 670/673 "
          "is the unswapped order (string < dash), not the 'SWAP pattern' the row names.",
          (config_pids("800", "300", "670", "673", 200),)),
    Entry("Self-modifying pipe chain WORKS", "REPORTED", NOTE_NOTIF + "; the 2 KB datagram is not either",
          (absent("auxv dumped"),)),
    Entry("Kernel timekeep shared page", "REPORTED",
          "The raw hexdump this analysis used is not committed."),
    Entry("CORRECTION: the page below stack_base", "REPORTED",
          "The row already says so: the UDP bytes are not in events.jsonl."),
    Entry("LOAD GADGET VERIFIED", "REPORTED",
          "The offset matches exploit/firmware/offsets/14.00.js (wk_load_rax_rdi_ret 0x9b7e7), "
          "but the 0xCAFEBABE read-back was a UDP stage dump; no 12-0x console log has it.",
          (in_file("exploit/firmware/offsets/14.00.js", "wk_load_rax_rdi_ret: 0x9b7e7"),
           lacks("beacons_2026120*.log", r"(?i)cafebabe"))),
    Entry("tried offsets 0x2965ba (unchanged)", "REPORTED", LIVE_TEST),
    Entry("c1 to stack_base offset = 0x1948", "REPORTED", UDP),
    Entry("32-bit JavaScript bitwise truncation bug", "PROVEN",
          "Follows from ECMAScript semantics (bitwise operators convert to 32-bit integers); "
          "not a console result."),
    Entry("Active stack pages (c1-0x1000 to c1+0x1000)", "REPORTED", UDP),
    Entry("mmap(PROT_RWX) returns valid address", "REPORTED",
          LIVE_TEST + "; the later RWX row says the opposite about execution"),
    Entry("mmap(MAP_FIXED) at 0x200000000 fails", "REPORTED", LIVE_TEST),
    Entry("debug_init(560) returns 0", "REPORTED", LIVE_TEST),
    Entry("All 40 mdbg_service sub-commands", "REPORTED", LIVE_TEST),
    Entry("Sysctl writes to machdep OIDs", "REPORTED", LIVE_TEST),
    Entry("ADD gadget `add rax,rdx;ret` NOT FOUND", "REPORTED", LIVE_TEST),
    Entry("namedobj_create(557) WORKS", "REPORTED", UDP),
    Entry("namedobj_delete(558) WORKS", "REPORTED", UDP),
    Entry("IPMI connect(0x400) does NOT block", "REPORTED", LIVE_TEST),
    Entry("IPMI disconnect(0x520) and destroy", "REPORTED", LIVE_TEST),
    Entry("thr_create(430) WORKS", "REPORTED",
          UDP + "; the dead-end 'WebKit process is THREADLESS' row disagrees"),
    Entry("Pipe trick self-modifying ROP chains WORK", "REPORTED", UDP),
    Entry("AIO init(670) + submit_cmd(669)", "REPORTED", UDP),
    Entry("AIO cancel(666) and delete(662)", "REPORTED", UDP),
    Entry("P9-2 error path IS reachable", "REPORTED", NOTE_NOTIF, (absent("P9-2 OK"),)),
    Entry("jitshm_create(533) BLOCKED", "REPORTED", LIVE_TEST),
    Entry("KERN_PROC_FILEDESC(33) BLOCKED", "REPORTED", LIVE_TEST),
    Entry("evf_create(538) + evf_delete(539) WORK", "REPORTED", UDP),
    Entry("EVF WAIT/DELETE RACE WORKS", "REPORTED",
          NOTE_NOTIF + "; the 'Pipe-write source index was WRONG' row says evf_wait received "
          "fd 16, not the evf id, so the race was likely never exercised",
          (absent("RACE OK"),)),
    Entry("EVF UAF spray-after-delete test", "REPORTED",
          NOTE_NOTIF + "; same fd-16 caveat as the race row", (absent("UAF OK"),)),
    Entry("recvfrom MSG_TRUNC ghost flag", "PARTIAL",
          "Consistent with 12-04: recv returned 0x37c while the dumped reply buffer stayed "
          "zero. The '192 bytes' run itself is not committed, and later recvs (0x110) did "
          "fill the buffer.",
          (has(L1204, r"PROBE_R kaslr_recv0=0x0+37c$"),)),
    Entry("CVE-2026-3038 (PF_ROUTE stack overflow) PATCHED", "REPORTED",
          "The sa_len=255 / sa_len=16 writes are not in the beacons; issue #357 later "
          "narrowed this verdict to the layout probed then."),
    Entry("kern.version (MIB {1,4}) WORKS", "REPORTED",
          NOTE_NOTIF + " (the 14.00 build string is not in any raw capture)",
          (absent("r229834"),)),
    Entry("hw.machine (MIB {6,1}) WORKS", "REPORTED", NOTE_NOTIF),
    Entry("kern.msgbuf (MIB {1,35})", "REPORTED", LIVE_TEST),
    Entry("vm.phys_segs EPERM, kenv EPERM", "REPORTED", LIVE_TEST),
    Entry("WebProcess fd layout on 14.00", "REPORTED", LIVE_TEST),
    Entry("ROP_LIMIT increased to 0xA000", "REPORTED", NOTE_NOTIF, (absent("XZONE OK"),)),
    Entry("130 sequential namedobj_create", "REPORTED", UDP),
    Entry("mdbg_service(601) ABI CORRECTED", "REPORTED", UDP),
    Entry("mdbg cmd 0x11 CRASHES", "REPORTED", NOTE_NOTIF, (absent("MDBG OK"),)),
    Entry("AF_ROUTE AUTHOR reflection did not leak", "PARTIAL",
          "The committed 12-04 replies carry rtm_addrs=0x37 (no RTA_AUTHOR) and no kernel "
          "pointer; the H5 part of the row is analysis.",
          (has(L1204, r"HEXDUMP kaslr_reply2?\+0x3c\|04050110[0-9a-f]{16}00000037"),)),
    Entry("mmap(PROT_RWX) WORKS on PS5 14.00", "REPORTED",
          "PID 85 (beacons_20261207_192634.log) logs getpid, then POC_ERR POC_CALL. Until the "
          "2026-12-11 boot.js fix, calls queued before a rejected one still ran, so part of "
          "the plan may have run unobserved; nothing committed shows what it returned.",
          (has("beacons_20261207_192634.log", r"\] VERDICT 85$"),
           has("beacons_20261207_192634.log", r"POC_ERR POC_CALL"))),
    Entry("shm_open(SHM_ANON) WORKS on PS5 14.00", "REPORTED", UDP),
    Entry("mmap(PROT_RW) WORKS", "REPORTED", UDP),
    Entry("400-pair mode (half memory)", "PARTIAL",
          "WINNER 342/344 occurs only when calibrated 335/337; re-calibrating to 342/344 "
          "moved WINNER to 349/351 (WINNER tracks the calibration), and no 400-pair boot "
          "reached a PID verdict.",
          (four_hundred_pair_mode(),)),
    Entry("POC_ERR \"write outside stage arena\"", "PROVEN",
          "POC_ERR write outside stage arena at 20:32:33 and 20:32:38, the run of PIDs 93/94.",
          (has("beacons_20261207_192754.log", r"POC_ERR write outside stage arena$", 2),
           has("beacons_20261207_192754.log", r"\] VERDICT 93$"),
           has("beacons_20261207_192754.log", r"\] VERDICT 94$"))),
    Entry("Exploit hit rate drops to ~0%", "PARTIAL",
          "12-07 shows WINNER drifting (idx 20-44) and GEOMETRY_DRIFT verdicts; that "
          "fragmentation causes it, and that a fresh console plus 30 s fixes it, is untested.",
          (has("beacons_20261207_*.log", r"EARLY_PLAN_GEOMETRY_DRIFT", 50),
           has("beacons_20261207_*.log", r"\] WINNER idx=20\|"))),
    # ---- Kernel offsets / mitigations (collaborator)
    Entry("KASLR leak via PF_ROUTE: CONFIRMED WORKING", "REPORTED",
          COLLAB + "; the 'did not leak' row and the corrected AUTHOR row narrow it"),
    Entry("`__stack_chk_guard` unslid", "REPORTED", COLLAB),
    Entry("`slide = leaked_ptr", "REPORTED", COLLAB),
    Entry("Leak target function: `rtsock_msg_buffer`", "REPORTED", COLLAB),
    Entry("DISPUTED kbase = 0xFFFFFFFFDB000000", "REPORTED", COLLAB),
    Entry("kwrite: redirect pktinfo", "REPORTED",
          "Collaborator hint; kwrite32_ipv6/kwrite64_ipv6 exist in exploit/native/kernel.js, "
          "but no committed capture shows a kernel write through them.",
          (in_file("exploit/native/kernel.js", "kwrite32_ipv6"),)),
    Entry("Clang forward-edge CFI ON", "REPORTED", COLLAB),
    Entry("Per-CPU UMA magazine randomized", "REPORTED", COLLAB),
    Entry("SMAP OFF", "REPORTED", COLLAB),
    Entry("Cap bit 62", "REPORTED", COLLAB),
)


# --------------------------------------------------------------------------
# Running the audit


@dataclass
class Result:
    entry: Entry
    row: Row | None
    problems: list[str]
    details: list[str]

    @property
    def ok(self) -> bool:
        return not self.problems


def run(path: Path = DISCOVERIES) -> tuple[list[Result], list[str]]:
    """Return per-entry results and file-level problems (unaudited rows)."""
    table = rows(path)
    results: list[Result] = []
    claimed: set[int] = set()
    for entry in AUDIT:
        matches = [row for row in table if entry.key in row.fact]
        problems: list[str] = []
        details: list[str] = []
        row = matches[0] if len(matches) == 1 else None
        if len(matches) != 1:
            problems.append(f"key matches {len(matches)} rows, expected 1")
        else:
            claimed.add(row.line)
            tag = row.tag
            if tag is None:
                problems.append(f"row has no [{entry.verdict} {AUDIT_DATE}] tag")
            elif tag[0] != entry.verdict:
                problems.append(f"row is tagged {tag[0]}, audit says {entry.verdict}")
        if entry.verdict not in VERDICTS:
            problems.append(f"unknown verdict {entry.verdict}")
        for check in entry.checks:
            passed, detail = check()
            details.append(detail)
            if not passed:
                problems.append("pinned fact no longer holds: " + detail)
        results.append(Result(entry, row, problems, details))
    unaudited = [f"line {row.line}: runtime row without an audit entry: {row.fact[:70]}"
                 for row in table if row.runtime and row.line not in claimed]
    return results, unaudited


def markdown(results: list[Result]) -> str:
    lines = ["| Row (start of fact) | Verdict | Why |", "|---|---|---|"]
    for result in results:
        key = result.entry.key.replace("|", "\\|")
        note = result.entry.note.replace("|", "\\|")
        lines.append(f"| {key} | {result.entry.verdict} | {note} |")
    return "\n".join(lines)


def summary(results: list[Result]) -> dict[str, int]:
    counts = {verdict: 0 for verdict in VERDICTS}
    for result in results:
        counts[result.entry.verdict] = counts.get(result.entry.verdict, 0) + 1
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--markdown", action="store_true", help="print the audit table")
    parser.add_argument("--check", action="store_true", help="exit 1 on any drift")
    args = parser.parse_args(argv)

    results, unaudited = run()
    if args.markdown:
        print(markdown(results))
        return 0

    for result in results:
        mark = "ok " if result.ok else "BAD"
        print(f"{mark} {result.entry.verdict:<12} {result.entry.key}")
        for detail in result.details:
            print(f"      {detail}")
        for problem in result.problems:
            print(f"      !! {problem}")
    for problem in unaudited:
        print(f"BAD {problem}")
    counts = summary(results)
    print("\n" + ", ".join(f"{k} {v}" for k, v in counts.items())
          + f" ({len(results)} runtime rows)")
    failed = [r for r in results if not r.ok]
    if args.check and (failed or unaudited):
        print(f"FAIL: {len(failed)} entries drifted, {len(unaudited)} rows unaudited",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
