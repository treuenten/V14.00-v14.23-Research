#!/usr/bin/env python3
"""Cross-check SYMBOLIC-NAME -> ADDRESS citations in the kernel docs against the
curated symbol table kernel-recon/symbols_named_14.22.csv.

This is the complementary axis to tools/kernel_symbol_crosscheck.py, which
resolves ADDRESS tokens (func_0x..., sub_<HEX8>) to names using the IDA-style
auto-generated list findings/kernel-14.22-function-names.tsv. Here we go the
other way: wherever a doc makes an EXPLICIT assertion of the form

    `symbol_name` = `0xffffffff8xxxxxxx`
    `symbol_name` @ `0xffffffff8xxxxxxx`
    `symbol_name` (`0xffffffff8xxxxxxx`)

we confirm the asserted address is one the curated table actually gives for that
symbol. A disagreement means a documentation inconsistency (a typo or a stale
copy), NOT a new runtime claim -- this tool proves nothing about hardware and
sends nothing anywhere. Offline, read-only.

Scope / precision rules (kept deliberately tight to avoid false positives):
  * Only the explicit connectors '=', '@', and '(' bind a name to an address.
    The word "at" is EXCLUDED on purpose: in these docs "calls X at 0x..." /
    "returns at 0x..." denotes a call-site / instruction address, not a function
    entry (e.g. findings/kernel/assembly_followup_1422_2026-12-04.md:14 says
    "Cleanup calls id_wlock at 0xffffffff805bb492", an instruction address, while
    id_wlock's entry is 0xffffffff805a2e90). Binding "at" would misread those.
  * The name and address must be adjacent with NO comma or semicolon between
    them, so comma-separated lists like "a = 0x.., b = 0x.., c = 0x.." never
    cross-match one item's address to the next item's name.
  * Only DISTINCTIVE names are checked: an underscore, length >= 8, and not a
    short common library name (lookup/wakeup/memcpy/...). Generic names recur at
    many addresses and are not reliably one-to-one in the curated table.

Exit status with --check: 0 if every checked citation agrees with the table (or
cites an address the table does not list for anyone, which is a reference the
table simply lacks, not a contradiction); 1 on any genuine disagreement.
"""
import argparse
import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV_PATH = ROOT / "kernel-recon" / "symbols_named_14.22.csv"
DOC_DIRS = [ROOT / "findings" / "kernel", ROOT / "kernel-recon"]

# Short, common library/helper names recur at many addresses; skip them.
COMMON = {
    "lookup", "wakeup", "memcpy", "copyout", "copyin", "strlen", "strcmp",
    "malloc", "memset", "printf", "panic", "bzero", "bcopy", "strcpy",
    "vprintf", "kassert", "realloc", "strncmp", "strncpy",
}

ADDR = r"0xffffffff8[0-9a-f]{7}"
# name <connector> addr ; connector in {= @ (} ; no comma/semicolon in the gap.
PAT = re.compile(
    r"`?([A-Za-z_][A-Za-z0-9_]{5,})`?[ \t]*(?:=|@|\()[ \t]*`?(" + ADDR + r")`?"
)


def distinctive(name):
    return ("_" in name) and len(name) >= 8 and name not in COMMON


def load_table():
    name_to_addrs = {}
    addr_to_name = {}
    with CSV_PATH.open(newline="") as fh:
        for row in csv.DictReader(fh):
            addr = (row.get("address") or "").strip().lower()
            name = (row.get("name") or "").strip()
            if addr.startswith("0xffffffff") and name:
                name_to_addrs.setdefault(name, set()).add(addr)
                addr_to_name[addr] = name
    return name_to_addrs, addr_to_name


def scan():
    name_to_addrs, addr_to_name = load_table()
    docs = []
    for d in DOC_DIRS:
        if d.is_dir():
            docs.extend(sorted(d.glob("*.md")))
    checked = []  # (file, line, name, addr)
    disagreements = []  # (file, line, name, asserted, expected_sorted, addr_owner)
    for doc in docs:
        rel = doc.relative_to(ROOT).as_posix()
        for lineno, line in enumerate(
            doc.read_text(encoding="utf-8", errors="replace").splitlines(), 1
        ):
            for m in PAT.finditer(line):
                name, addr = m.group(1), m.group(2).lower()
                if name not in name_to_addrs or not distinctive(name):
                    continue
                checked.append((rel, lineno, name, addr))
                if addr not in name_to_addrs[name]:
                    disagreements.append(
                        (
                            rel,
                            lineno,
                            name,
                            addr,
                            sorted(name_to_addrs[name]),
                            addr_to_name.get(addr, "(unmapped)"),
                        )
                    )
    # De-dup identical citations (same file/line/name/addr).
    seen, uniq = set(), []
    for c in checked:
        if c not in seen:
            seen.add(c)
            uniq.append(c)
    return name_to_addrs, uniq, disagreements


def summary():
    """One canonical line describing the current result.

    Embedded verbatim in the report doc so a test can assert the two stay in
    step: if the corpus changes the count or introduces a disagreement, the line
    changes and the report must be regenerated.
    """
    name_to_addrs, checked, disagreements = scan()
    return (
        f"{len(checked)} distinctive name->address citations checked across "
        f"findings/kernel/*.md and kernel-recon/*.md; {len(disagreements)} "
        f"disagreement(s) against kernel-recon/symbols_named_14.22.csv "
        f"({len(name_to_addrs)} named symbols)."
    )


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--check",
        action="store_true",
        help="exit non-zero if any name->address citation disagrees with the table",
    )
    args = ap.parse_args(argv)

    if not CSV_PATH.is_file():
        print(f"ERROR: curated table not found: {CSV_PATH}", file=sys.stderr)
        return 2

    name_to_addrs, checked, disagreements = scan()

    if args.check:
        if disagreements:
            print(
                f"FAIL: {len(disagreements)} name->address citation(s) disagree "
                f"with {CSV_PATH.relative_to(ROOT).as_posix()}:"
            )
            for rel, ln, name, asserted, expected, owner in disagreements:
                print(
                    f"  {rel}:{ln}  {name} asserted @ {asserted}; "
                    f"table has {name}={expected}; {asserted} -> {owner}"
                )
            return 1
        print(
            f"OK: {len(checked)} distinctive name->address citation(s) across "
            f"{sum(1 for d in DOC_DIRS if d.is_dir())} doc dir(s) agree with "
            f"{CSV_PATH.relative_to(ROOT).as_posix()} "
            f"({len(name_to_addrs)} named symbols)."
        )
        return 0

    print(f"Curated symbols: {len(name_to_addrs)}")
    print(f"Distinctive name->address citations checked: {len(checked)}")
    print(f"Disagreements: {len(disagreements)}\n")
    for rel, ln, name, asserted, expected, owner in disagreements:
        print(f"{rel}:{ln}  {name} asserted @ {asserted}")
        print(f"    table: {name}={expected}; {asserted} -> {owner}\n")
    if not disagreements:
        print("(all checked citations agree with the curated table)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
