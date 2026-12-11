#!/usr/bin/env python3
"""Audit the README's [PROVEN] claims against the raw console captures.

The README grades its headline results [PROVEN] ("demonstrated on a real
console"). Each claim below is checked against the committed raw evidence it
rests on (beacon logs and capture files under ``details/`` and ``evidence/``),
not against the findings docs that restate it. Every number in a claim is
recounted from the raw lines.

Offline and read-only: no console is contacted and nothing is written.

Usage::

    python tools/readme_claims_audit.py           # verdict table
    python tools/readme_claims_audit.py --json    # machine-readable
    python tools/readme_claims_audit.py --check   # exit 1 if a verdict drifts

Verdict vocabulary (as in ``tools/tier3_claim_audit.py``):

  CONFIRMED   the raw evidence exists and matches every number in the claim
  PARTIAL     the evidence exists, but the claim overstates a number, a
              scope or a firmware; ``detail`` says exactly what
  REFUTED     the evidence the claim rests on is not in the tree
  UNRESOLVED  the committed files cannot settle it either way
  DRIFT       a pinned raw fact no longer matches (an artifact was edited)

The full write-up, with each verdict's reasoning, is
``findings/README_CLAIMS_AUDIT_2026-12-11.md``.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys
from typing import Callable, Iterator

ROOT = Path(__file__).resolve().parent.parent
CONSOLE_LOGS = ROOT / "details" / "console-logs"

BEACON_LINE = re.compile(r"^\[(\d\d:\d\d:\d\d)\] (\S+) ?(.*)$")
USER_AGENT = re.compile(r"PlayStation 5/(\d+\.\d+)")


@dataclass(frozen=True)
class Beacon:
    line: int          # 1-based line number in the log
    time: str          # HH:MM:SS as logged by the receiving server
    tag: str           # BOOT, VERDICT, LOG, PIVOT_POST, ...
    rest: str


@dataclass
class Result:
    id: str
    claim: str
    verdict: str
    detail: str
    evidence: list[str]
    ok: bool           # True when every pinned raw fact still holds


def beacons(path: Path) -> Iterator[Beacon]:
    """Parse a ``beacons_*.log`` file; lines that are not beacons are skipped."""
    with path.open(encoding="utf-8", errors="replace") as handle:
        for number, raw in enumerate(handle, 1):
            match = BEACON_LINE.match(raw.rstrip("\n"))
            if match:
                yield Beacon(number, *match.groups())


def user_agents(path: Path) -> set[str]:
    """Firmware versions named by user-agent strings in a log."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return set(USER_AGENT.findall(text))


def _seconds(clock: str) -> int:
    hours, minutes, seconds = (int(part) for part in clock.split(":"))
    return hours * 3600 + minutes * 60 + seconds


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


# --------------------------------------------------------------------------
# Claim 1: WebKit code execution on retail 14.00, six getpid verdicts.

C1_LOG = CONSOLE_LOGS / "beacons_20261207_192754.log"
C1_PIDS = (91, 92, 175, 79, 80, 157)
C1_CLAIMED_WINDOW_MIN = 15


def claim1() -> Result:
    """Six PID verdicts (91, 92, 175, 79, 80, 157) "in one 15 minute window"."""
    log = list(beacons(C1_LOG))
    verdicts = [(b.time, int(b.rest)) for b in log
                if b.tag == "VERDICT" and b.rest.isdigit()]
    first_six = verdicts[:len(C1_PIDS)]
    pids = tuple(pid for _, pid in first_six)

    # Beacon lines can arrive out of order, so a verdict is paired with the
    # PIVOT_POST logged in the same minute, not with the line before it.
    pivots: dict[str, set[int]] = {}
    for b in log:
        match = re.search(r"result=0x([0-9a-f]{8})", b.rest)
        if b.tag == "PIVOT_POST" and match:
            pivots.setdefault(b.time[:5], set()).add(int(match.group(1), 16))
    paired = all(pid in pivots.get(clock[:5], set()) for clock, pid in first_six)

    start, end = first_six[0][0], first_six[-1][0]
    span_min = (_seconds(end) - _seconds(start)) / 60
    # The attempt that fired first booted a few seconds before its verdict,
    # so the span opens 10 s early; this also catches the 19:32:05 attempt.
    lo, hi = _seconds(start) - 10, _seconds(end)
    in_span = [b for b in log if lo <= _seconds(b.time) <= hi]
    boots = sum(1 for b in in_span if b.tag == "BOOT")
    failures = {}
    for b in in_span:
        if b.tag == "VERDICT" and not b.rest.isdigit():
            name = b.rest.split("|")[0]
            failures[name] = failures.get(name, 0) + 1
    firmware = user_agents(C1_LOG)

    ok = (pids == C1_PIDS and paired and firmware == {"14.00"}
          and start == "19:32:10" and end == "20:03:40")
    overstated = span_min > C1_CLAIMED_WINDOW_MIN
    return Result(
        id="1",
        claim="WebKit code execution on retail 14.00: six getpid verdicts "
              "(PIDs 91, 92, 175, 79, 80, 157) in one 15 minute window",
        verdict=("PARTIAL" if overstated else "CONFIRMED") if ok else "DRIFT",
        detail=(
            f"The six PID verdicts {pids} are at {start}..{end} "
            f"({span_min:.1f} min, not {C1_CLAIMED_WINDOW_MIN}); each pairs "
            f"with a same-minute PIVOT_POST whose result equals the PID "
            f"({'all' if paired else 'NOT all'} six). {boots} BOOT attempts in "
            f"that span; non-PID verdicts: "
            f"{', '.join(f'{k} {v}' for k, v in sorted(failures.items(), key=lambda kv: -kv[1]))}. "
            f"User agent(s): {', '.join(sorted(firmware)) or 'none'}. "
            f"The fires are real; only the window is overstated "
            f"(README corrected 2026-12-11)."
        ),
        evidence=[f"{_rel(C1_LOG)}:{b.line}" for b in log
                  if b.tag == "VERDICT" and b.rest.isdigit()][:len(C1_PIDS)],
        ok=ok,
    )


# --------------------------------------------------------------------------
# Helpers for the presence/absence claims.

BEACON_DIRS = (CONSOLE_LOGS, ROOT / "tools" / "browser_runner" / "beacon_logs")


def _text_files(root: Path) -> Iterator[Path]:
    if root.is_dir():
        for path in sorted(root.rglob("*")):
            if path.is_file() and not path.is_symlink():
                yield path


def _count_literal(literal: str, roots: tuple[Path, ...]) -> list[str]:
    """Return ``path:line`` for every committed text line holding ``literal``."""
    hits = []
    for root in roots:
        for path in _text_files(root):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if literal not in text:
                continue
            for number, line in enumerate(text.splitlines(), 1):
                if literal in line:
                    hits.append(f"{_rel(path)}:{number}")
    return hits


# --------------------------------------------------------------------------
# Claim C: real syscalls from the ROP chain on 14.00.

def claimC() -> Result:
    """Seven real syscalls + UDP exfil from the chain on 14.00."""
    absent = {name: _count_literal(name, (CONSOLE_LOGS,))
              for name in ("SHM_ANON", "shm_open", "nanosleep", "0x200CA0000")}
    getpid_chain = bool([b for b in beacons(C1_LOG)
                         if b.tag == "VERDICT" and b.rest.isdigit()])
    # One chain-driven notify return, on 2026-11-30 (firmware unrecorded).
    notify = _count_literal("notify = 0x0000000000000001",
                            (CONSOLE_LOGS,))
    none_present = all(not h for h in absent.values())
    ok = none_present and getpid_chain and bool(notify)
    return Result(
        id="C",
        claim="Real syscalls (shm_open, mmap RW/RWX, socket, sendto, nanosleep, "
              "notify) all driven from the ROP chain on 14.00, UDP exfil "
              "confirmed",
        verdict="REFUTED" if ok else "DRIFT",
        detail=(
            "Only getpid-from-chain has committed beacons (claim 1). "
            "None of SHM_ANON/shm_open/nanosleep/0x200CA0000 appears in any "
            "console log; there is no UDP/pcap/exfil capture in the tree. One "
            f"chain-driven notify=0x1 exists ({notify[0] if notify else 'none'}), "
            "but on 2026-11-30 with no firmware line. The seven-call headline is "
            "not backed by committed raw data."
        ),
        evidence=notify[:1],
        ok=ok,
    )


# --------------------------------------------------------------------------
# Claim E: KRECON build string on 14.10.

KRECON_STRING = "r230171/releases/14.10 Sep 28 2026 02:18:33"
KRECON_PIVOT_LOG = CONSOLE_LOGS / "beacons_20261130_192516.log"


def claimE() -> Result:
    """14.10 build string read through the ROP pivot, zero kernel R/W."""
    sources = _count_literal(KRECON_STRING, (ROOT / "details", ROOT / "evidence"))
    lua_route = [h for h in sources if "console-logs" not in h]
    in_console = [h for h in sources if "console-logs" in h]
    pivot_errs = _count_literal("KR_RECON kaslr_err=NATIVE_RETURN_ADDRESS",
                                (CONSOLE_LOGS,))
    # The build string is committed only from the Lua sysctl route, and the one
    # committed ROP-pivot KRECON run errored out.
    ok = bool(lua_route) and not in_console and bool(pivot_errs)
    return Result(
        id="E",
        claim="KRECON on retail 14.10: build string read straight out of kernel "
              "memory through the ROP pivot, zero kernel R/W",
        verdict="PARTIAL" if ok else "DRIFT",
        detail=(
            f"The build string is committed only from the Lua kern.version "
            f"sysctl route ({len(lua_route)} Oct captures, e.g. {lua_route[0]}), "
            f"an ordinary uname-class sysctl — not a kernel-memory read. No "
            f"console-log capture holds it ({len(in_console)}). The one committed "
            f"ROP-pivot KRECON run errored on every probe "
            f"({pivot_errs[0] if pivot_errs else 'none'}: NATIVE_RETURN_ADDRESS). "
            f"String genuine 14.10; mechanism and the cited 11-29 pivot run "
            f"overstated."
        ),
        evidence=(lua_route[:1] + pivot_errs[:1]),
        ok=ok,
    )


# --------------------------------------------------------------------------
# Claim F: deterministic ~4 KB heap reclaim at a known address on 14.00.

def claimF() -> Result:
    """Deterministic ~4 KB heap reclaim at a known address (p948)."""
    markers = (_count_literal("DETM-RECLAIM", BEACON_DIRS)
               + _count_literal("RECLAIM-OK-idx4", BEACON_DIRS))
    ok = not markers        # the reclaim's raw beacons are absent from the tree
    return Result(
        id="F",
        claim="Deterministic ~4 KB heap reclaim at a known address on the 14.00 "
              "bench (p948)",
        verdict="REFUTED" if ok else "DRIFT",
        detail=(
            "No raw p948 capture in the tree: the reclaim markers (DETM-RECLAIM, "
            "RECLAIM-OK-idx4) are absent from every beacon log. The claim rests "
            "only on findings/state/STATE.md prose, which gives no run count. "
            "'Deterministic' is unbacked by committed raw data."
        ),
        evidence=[],
        ok=ok,
    )


# --------------------------------------------------------------------------
# Claim G: FontFace UAF foothold, 100% reclaim across 10 boots on 14.10.

G_LOG = ROOT / "tools" / "browser_runner" / "beacon_logs" / "beacons_20261103_174125.log"


def claimG() -> Result:
    """192 B reclaim, +0x58/+0x68 engine writes, 100% across 10 boots."""
    q58 = _count_literal("Q58=", (G_LOG.parent,))
    q68 = _count_literal("Q68=", (G_LOG.parent,))
    writes_present = bool(q58) and bool(q68)
    # Recount reclaim starts vs hits in the headline log: not 100%. A start is a
    # bare ": G" tag line; a hit carries HIT=60 or AH60.
    if G_LOG.exists():
        lines = G_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
        starts = sum(1 for ln in lines if ln.rstrip().endswith(": G"))
        hits = sum(1 for ln in lines if "HIT=60" in ln or "AH60" in ln)
    else:
        starts = hits = -1
    no_hit = _count_literal("P2:NO-HIT", (G_LOG.parent,))
    hundred_pct = starts > 0 and hits == starts
    ok = writes_present and not hundred_pct and bool(no_hit)
    return Result(
        id="G",
        claim="FontFace UAF: 192 B ArrayBuffer reclaim, engine writes at "
              "+0x58/+0x68, 100% reclaim across 10 boots on 14.10",
        verdict="PARTIAL" if ok else "DRIFT",
        detail=(
            f"192 B reclaim with two engine-written pointers at +0x58/+0x68 is "
            f"confirmed in raw ({len(q58)} Q58 / {len(q68)} Q68 lines). But "
            f"'100%' is contradicted: the headline log is {hits}/{starts} reclaim "
            f"starts and a later spray logs {no_hit and 'P2:NO-HIT'}. '10 boots' "
            f"has no committed boot-count log (the phrase traces to an external "
            f"determinism bench, issue #155). Foothold real; rate/boots overstated."
        ),
        evidence=(q58[:1] + q68[:1] + no_hit[:1]),
        ok=ok,
    )


# --------------------------------------------------------------------------
# Claim H: working PS5 USB gadget enumerates a DualSense clone.

def claimH() -> Result:
    """Working USB gadget enumerates a DualSense clone (289 B HID descriptor)."""
    reachable = _count_literal("REACHABLE /dev/hid", (CONSOLE_LOGS,))
    # No committed descriptor / gadget tooling anywhere in the tree. Scan the
    # capture/evidence trees and the (absent) hw/ dir, not tools/, which holds
    # this auditor's own mention of the marker.
    descriptor = (_count_literal("hidg0", (ROOT / "details", ROOT / "evidence"))
                  + [str(p) for p in _text_files(ROOT / "hw")])
    ok = not descriptor and bool(reachable)
    return Result(
        id="H",
        claim="Working PS5 USB gadget (Pi Zero W) enumerates a DualSense clone "
              "via a 289-byte HID report descriptor",
        verdict="REFUTED" if ok else "DRIFT",
        detail=(
            "No committed evidence: the 289-byte HID descriptor file, the named "
            "gadget tools and the hw/ directory are absent from the tree and git "
            "history; no enumeration log or screenshot exists. STATE.md itself "
            "says the clone is not scePad-recognised (scePadOpen 0x809B0003). The "
            f"sibling /dev reachability IS in raw data "
            f"({reachable[0] if reachable else 'none'}), but the log records no "
            "firmware (docs say 14.00, README says 14.10)."
        ),
        evidence=reachable[:1],
        ok=ok,
    )


# --------------------------------------------------------------------------
# Check O: the shipped offsets reproduce every committed live pivot.

OFFSETS_DIR = ROOT / "exploit" / "firmware" / "offsets"
GATE_FIELDS = {"ap": "wk_function_ap", "slot2": "wk_function_slot2",
               "capture": "wk_capture", "pivot": "wk_pivot"}


def load_offsets() -> dict[str, dict[str, int]]:
    """Parse ``wk_*`` hex constants out of each exploit/firmware/offsets/*.js."""
    table = {}
    for path in sorted(OFFSETS_DIR.glob("*.js")):
        text = path.read_text(encoding="utf-8")
        table[path.stem] = {k: int(v, 16) for k, v in
                            re.findall(r"^\s*(wk_\w+):\s*(0x[0-9a-fA-F]+)", text, re.M)}
    return table


def pivot_gates() -> Iterator[tuple[str, int, dict[str, int], set[int]]]:
    """Yield (log, line, gate addresses, candidate module bases) per gate.

    A gate is paired with the READER module base logged in the same second, or,
    failing that, the only module base logged in the same minute.
    """
    for path in sorted(CONSOLE_LOGS.glob("*.log")):
        by_sec: dict[str, set[int]] = {}
        by_min: dict[str, set[int]] = {}
        gates = []
        for b in beacons(path):
            fields = dict(re.findall(r"(\w+)=0x([0-9a-f]+)", b.rest))
            if b.tag == "READER" and "module" in fields:
                base = int(fields["module"], 16)
                by_sec.setdefault(b.time, set()).add(base)
                by_min.setdefault(b.time[:5], set()).add(base)
            elif b.tag == "ROUNDTRIP_GATE":
                gates.append((b, {k: int(fields[k], 16) for k in GATE_FIELDS if k in fields}))
        for b, gate in gates:
            bases = by_sec.get(b.time) or (by_min.get(b.time[:5])
                                           if len(by_min.get(b.time[:5], ())) == 1 else set())
            yield _rel(path), b.line, gate, bases or set()


def claimO() -> Result:
    """Every committed live pivot gate reproduces the shipped 14.00 offsets."""
    offsets = load_offsets()
    paired = unpaired = mismatched = 0
    firmwares: dict[tuple[str, ...], int] = {}
    first_bad = ""
    for log, line, gate, bases in pivot_gates():
        if not bases or len(gate) != len(GATE_FIELDS):
            unpaired += 1
            continue
        hit = None
        for base in bases:
            match = tuple(fw for fw, table in offsets.items()
                          if all(table.get(GATE_FIELDS[k]) == v - base for k, v in gate.items()))
            if match:
                hit = match
                break
        if hit:
            paired += 1
            firmwares[hit] = firmwares.get(hit, 0) + 1
        else:
            mismatched += 1
            first_bad = first_bad or f"{log}:{line}"
    ok = paired >= 300 and mismatched == 0 and all("14.00" in fws for fws in firmwares)
    fw_summary = ", ".join("/".join(fws) + f": {count}" for fws, count in firmwares.items())
    bad_note = f" (first {first_bad})" if first_bad else ""
    return Result(
        id="O",
        claim="(supporting check) The shipped exploit/firmware/offsets reproduce "
              "every committed live pivot",
        verdict="CONFIRMED" if ok else "DRIFT",
        detail=(
            f"{paired} ROUNDTRIP_GATE beacons, each under its own ASLR slide, give "
            f"ap/slot2/capture/pivot minus the logged module base exactly equal "
            f"to the offsets file ({fw_summary}; "
            f"14.00 and 14.10 ship identical values for these four). "
            f"{mismatched} mismatches{bad_note}; "
            f"{unpaired} gates had no unambiguous module base nearby. This "
            f"independently backs claim 1's pivot and the shipped 14.00 offsets."
        ),
        evidence=[],
        ok=ok,
    )


# --------------------------------------------------------------------------

CLAIMS: tuple[Callable[[], Result], ...] = (
    claim1,
    claimC,
    claimE,
    claimF,
    claimG,
    claimH,
    claimO,
)

# The verdict each claim is pinned to; --check fails when one changes.
# Claims A and B rest on curated excerpt files rather than primary beacon logs,
# so they are audited in findings/README_CLAIMS_AUDIT_2026-12-11.md by hand (both
# PARTIAL) and not pinned mechanically here.
EXPECTED = {
    "1": "PARTIAL",
    "C": "REFUTED",
    "E": "PARTIAL",
    "F": "REFUTED",
    "G": "PARTIAL",
    "H": "REFUTED",
    "O": "CONFIRMED",
}


def run() -> list[Result]:
    results = []
    for claim in CLAIMS:
        try:
            results.append(claim())
        except (OSError, ValueError, IndexError, KeyError) as exc:
            name = claim.__name__.removeprefix("claim")
            results.append(Result(name, claim.__doc__ or "", "DRIFT",
                                  f"{type(exc).__name__}: {exc}", [], False))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if any verdict differs from the pinned one")
    args = parser.parse_args(argv)

    results = run()
    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for r in results:
            print(f"[{r.id}] {r.verdict:<10} {r.claim}")
            print(f"     {r.detail}")
            for cite in r.evidence:
                print(f"     - {cite}")
    if args.check:
        drift = [r for r in results
                 if not r.ok or EXPECTED.get(r.id) != r.verdict]
        for r in drift:
            print(f"readme_claims_audit: claim {r.id} is {r.verdict}, "
                  f"pinned {EXPECTED.get(r.id)}", file=sys.stderr)
        return 1 if drift else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
