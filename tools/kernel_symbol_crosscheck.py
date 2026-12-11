#!/usr/bin/env python3
"""Cross-check kernel function references in findings/kernel/*.md against the
committed 14.22 symbol table.

``findings/kernel-14.22-function-names.tsv`` (upstream #358) lists every 14.22
kernel function as ``ea<TAB>name<TAB>size<TAB>thunk``. The analysis docs refer
to functions by address in three forms:

  func_0x<hex>   / sub_0x<hex>   an explicit unslid address
  sub_<HEX8>                     IDA-style, implies the 0xffffffff prefix

This tool resolves every such reference against the table and classifies it:

  exact      the address is a function entry; the table names it
  interior   the address is inside a function but not its entry (offset given)
  unmapped   the address is in no listed function (a gap, a data address, or
             an address from a different build)

It then checks a pinned set of notable references (``CLAIMS``) whose
resolution corroborates or questions a specific claim in the analysis docs
(mostly ``findings/state/DISCOVERIES.md``). ``--check`` fails if a claim's
token leaves the docs or resolves differently, so the docs and the table
cannot drift apart silently.

Offline and read-only.

Usage::

    python tools/kernel_symbol_crosscheck.py            # summary + claims
    python tools/kernel_symbol_crosscheck.py --json
    python tools/kernel_symbol_crosscheck.py --markdown # table for the report
    python tools/kernel_symbol_crosscheck.py --check    # exit 1 on drift
"""

from __future__ import annotations

import argparse
import bisect
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
TSV = ROOT / "findings" / "kernel-14.22-function-names.tsv"
DOCS = sorted((ROOT / "findings" / "kernel").glob("*.md")) + sorted((ROOT / "findings" / "state").glob("*.md"))

FUNC_REF = re.compile(r"\b(?:func|sub)_0x([0-9a-fA-F]{8,16})\b")
SUB_REF = re.compile(r"\bsub_(8[0-9A-Fa-f]{7})\b")  # implies the 0xffffffff prefix
KERNEL_PREFIX = 0xFFFFFFFF00000000


@dataclass(frozen=True)
class Symbol:
    ea: int
    name: str
    size: int


@dataclass(frozen=True)
class Resolution:
    kind: str          # exact | interior | unmapped
    name: str | None
    ea: int | None
    offset: int | None  # bytes past the entry, for interior

    def describe(self) -> str:
        if self.kind == "exact":
            return f"exact:{self.name}"
        if self.kind == "interior":
            return f"interior:{self.name}+{hex(self.offset)}"
        return "unmapped"


class SymbolTable:
    def __init__(self, rows: list[Symbol]):
        self.rows = sorted(rows, key=lambda s: s.ea)
        self._eas = [s.ea for s in self.rows]
        self.by_name: dict[str, int] = {}
        for sym in self.rows:
            self.by_name.setdefault(sym.name, sym.ea)

    def resolve(self, addr: int) -> Resolution:
        index = bisect.bisect_right(self._eas, addr) - 1
        if index < 0:
            return Resolution("unmapped", None, None, None)
        sym = self.rows[index]
        if sym.ea == addr:
            return Resolution("exact", sym.name, sym.ea, 0)
        if addr < sym.ea + sym.size:
            return Resolution("interior", sym.name, sym.ea, addr - sym.ea)
        return Resolution("unmapped", None, None, None)


def load_table(path: Path = TSV) -> SymbolTable:
    rows: list[Symbol] = []
    with path.open(encoding="utf-8") as handle:
        next(handle, None)  # header
        for line in handle:
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 3 and parts[0].startswith("0x"):
                rows.append(Symbol(int(parts[0], 16), parts[1], int(parts[2])))
    return SymbolTable(rows)


def addr_of(token: str) -> int | None:
    """The unslid address a reference token names, or None."""
    match = FUNC_REF.search(token)
    if match:
        return int(match.group(1), 16)
    match = SUB_REF.search(token)
    if match:
        return KERNEL_PREFIX | int(match.group(1), 16)
    return None


# --------------------------------------------------------------------------
# Bulk scan


@dataclass
class RefHit:
    token: str
    addr: int
    resolution: Resolution
    doc: str


def scan(table: SymbolTable, docs: list[Path] = DOCS) -> list[RefHit]:
    hits: list[RefHit] = []
    seen: set[tuple[str, str]] = set()
    pattern = re.compile(r"\b(?:func|sub)_0x[0-9a-fA-F]{8,16}\b|\bsub_8[0-9A-Fa-f]{7}\b")
    for doc in docs:
        text = doc.read_text(encoding="utf-8", errors="replace")
        rel = doc.relative_to(ROOT).as_posix()
        for token in pattern.findall(text):
            if (token, rel) in seen:
                continue
            seen.add((token, rel))
            addr = addr_of(token)
            if addr is not None:
                hits.append(RefHit(token, addr, table.resolve(addr), rel))
    return hits


def counts(hits: list[RefHit]) -> dict[str, int]:
    out = {"exact": 0, "interior": 0, "unmapped": 0}
    for hit in hits:
        out[hit.resolution.kind] += 1
    return out


# --------------------------------------------------------------------------
# Pinned claims


@dataclass(frozen=True)
class Claim:
    token: str      # the reference token as it appears in a doc
    expect: str     # resolution.describe() prefix: "exact:NAME" or "unmapped"
    note: str       # what the resolution says about the doc's claim


CLAIMS: tuple[Claim, ...] = (
    Claim("sub_80D2F990", "exact:return_zero_stub_second",
          "DISCOVERIES: 'sub_80D2F990 (Sony dev-mode gate) = return 0 HARDCODED'. "
          "The table names it a return-zero stub — corroborated."),
    Claim("sub_807ADEE0", "exact:stub_return_zero_5",
          "DISCOVERIES: 'sub_807ADEE0 = return 0 HARDCODED' (kinfo_proc gate). "
          "Named a return-zero stub — corroborated."),
    Claim("sub_80811680", "exact:ctx_flag_test_bit62",
          "DISCOVERIES: 'sub_80811680 (rcmgr ucred check): checks bit 62'. "
          "The table name encodes bit 62 — corroborated."),
    Claim("sub_80811D00", "exact:proc_flags111_bit0_get",
          "DISCOVERIES: 'sub_80811D00 (debug_menu second check): checks bit 0'. "
          "The table name encodes bit 0; the byte offset it reads (flags+0x111) "
          "differs from the doc's ucred+0x6F framing — same bit, different base."),
    Claim("sub_80812030", "exact:sys_is_devmode_enabled",
          "DISCOVERIES: 'sub_80812030 (kinfo_proc gate)'. The table names it the "
          "dev-mode check — consistent."),
    Claim("sub_80475518", "exact:j_ctx_desc_type_eq_0x4800000000010003",
          "DISCOVERIES: 'sub_80475518(cred)' in the fill_kinfo_proc gate. The "
          "table resolves it to a credential-type-compare thunk."),
    Claim("sub_80745F10", "exact:proc_fill_kinfo_vmmap_entry",
          "Referenced in the KERN_PROC_VMMAP analysis; the table confirms it is "
          "the vmmap-entry fill routine."),
    Claim("func_0xffffffff80811cb0", "exact:proc_has_cap_bit_5e_or_vnode_check",
          "DISCOVERIES: jitshm_create's 'credential check func_0xffffffff80811cb0'. "
          "The table resolves it to a capability-or-vnode check — consistent."),
    Claim("func_0xffffffff80991c10", "exact:fd_get_file_wrapper",
          "DISAGREEMENT: agent_syscalls_pass10b.md calls 0x80991c10 'the 64-bit "
          "fetch-from-user routine returning -1 on fault' and uses it to walk a "
          "frame chain, but the table names it fd_get_file_wrapper (an fd-table "
          "lookup, not a user fetch). One of the two is mislabelled; reconcile "
          "before trusting that decompiled frame-walk."),
)

# Named-function claims that do NOT resolve to a function entry in this table,
# pinned so a later edit (or a corrected table) is noticed.
UNRESOLVED_ADDRS: tuple[tuple[str, int, str], ...] = (
    ("sysctl_machdep_rcmgr_debug_menu", 0xFFFFFFFF80EB8930,
     "DISCOVERIES/debug_settings docs cite this 14.22 address for the debug-menu "
     "sysctl handler, but it is not a function entry in this table (interior of a "
     "small unrelated function, +0x1580). Either the table omits it or the cited "
     "address is from a different 14.22 build; confirm before relying on it."),
    ("dce_close", 0xFFFFFFFF808A1C90,
     "DISCOVERIES.md cites this 14.22 address for the 8-byte dce_close stub ('xor "
     "eax,eax; ret'). It is in a table gap (0x808a14bd..0x808a32b0, between "
     "dce_usereop_get_global_flag and dce_usereop_find_slot_by_id), so the table "
     "cannot confirm it; and it is 0x250 (592) bytes into the 667-byte dce_open at "
     "0x808a1a40 (dce_hid_analysis), i.e. interior to dce_open, not a separate "
     "close entry. Likely a c90<->ce0 slip for the 0x808a1ce0 row below. "
     "Authoritative 14.22 ELF uncommitted."),
    ("dce_close", 0xFFFFFFFF808A1CE0,
     "findings/kernel/dce_hid_analysis_2026-12-07.md cites THIS address for the "
     "8-byte dce_close stub (open 0x808a1a40 +667 ends 0x808a1cdb; close "
     "0x808a1ce0; dispatch 0x808a1cf0 -- an internally consistent sequence). Also "
     "in the 0x808a14bd..0x808a32b0 gap, so unverifiable against this table, but "
     "unlike DISCOVERIES' 0x808a1c90 it is consistent with dce_open's extent. "
     "Intra-repo disagreement flagged 2026-12-11; confirm against the 14.22 ELF."),
)


@dataclass
class ClaimResult:
    claim: Claim
    got: str
    present: bool
    ok: bool


def check_claims(table: SymbolTable, docs: list[Path] = DOCS) -> list[ClaimResult]:
    corpus = "\n".join(doc.read_text(encoding="utf-8", errors="replace") for doc in docs)
    results: list[ClaimResult] = []
    for claim in CLAIMS:
        present = re.search(r"\b" + re.escape(claim.token) + r"\b", corpus) is not None
        addr = addr_of(claim.token)
        got = table.resolve(addr).describe() if addr is not None else "no-address"
        results.append(ClaimResult(claim, got, present, present and got == claim.expect))
    return results


def check_unresolved(table: SymbolTable) -> list[tuple[str, int, bool, str]]:
    out = []
    for name, addr, note in UNRESOLVED_ADDRS:
        res = table.resolve(addr)
        out.append((name, addr, res.kind != "exact", res.describe()))
    return out


# --------------------------------------------------------------------------
# Output


def markdown(claims: list[ClaimResult]) -> str:
    lines = ["| Reference | Resolves to | Note |", "|---|---|---|"]
    for result in claims:
        note = result.claim.note.replace("|", "\\|")
        lines.append(f"| `{result.claim.token}` | {result.got} | {note} |")
    for name, addr, note in UNRESOLVED_ADDRS:
        lines.append(f"| `{name}` @ {hex(addr)} | (no function entry) | {note.replace('|', chr(92) + '|')} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    table = load_table()
    hits = scan(table)
    claims = check_claims(table)
    unresolved = check_unresolved(table)
    tally = counts(hits)

    if args.json:
        print(json.dumps({
            "counts": tally,
            "claims": [{"token": r.claim.token, "got": r.got, "ok": r.ok} for r in claims],
            "unresolved": [{"name": n, "addr": hex(a), "still_unmapped": u} for n, a, u, _ in unresolved],
        }, indent=2))
        return 0

    if args.markdown:
        print(markdown(claims))
        return 0

    print(f"{len(hits)} function references across {len(DOCS)} docs: "
          f"{tally['exact']} exact, {tally['interior']} interior, {tally['unmapped']} unmapped\n")
    for result in claims:
        mark = "ok " if result.ok else "BAD"
        miss = "" if result.present else " (token not in docs)"
        print(f"{mark} {result.claim.token} -> {result.got}{miss}")
    print()
    for name, addr, still, got in unresolved:
        mark = "ok " if still else "BAD"
        print(f"{mark} {name} @ {hex(addr)}: {got} (expected not-a-function-entry)")

    failed = [r for r in claims if not r.ok] + [u for u in unresolved if not u[2]]
    if args.check and failed:
        print(f"\nFAIL: {len(failed)} cross-check(s) drifted", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
