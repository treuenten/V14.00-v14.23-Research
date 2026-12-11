#!/usr/bin/env python3
"""Cross-check ABSOLUTE unslid VA <-> RVA arithmetic in the kernel docs.

This is the third consistency axis in the tools/ family, complementing the two
name/address checkers:
  * tools/kernel_symbol_crosscheck.py       address  -> name
  * tools/kernel_name_addr_crosscheck.py    name     -> address
  * tools/rva_base_crosscheck.py  (this)    absolute <-> RVA (the arithmetic)

The 14.22 kernel is linked at unslid text base 0xffffffff80210000, so for every
global the identity

    (absolute_VA & 0xffffffff) - 0x80210000 == RVA

must hold. A recurring documentation bug in this corpus (run 17 finding F17-3)
is "base confusion": an RVA computed against the wrong base -- 0x82210000 (off by
0x2000000, giving 0x1.../0x15...) or 0x80000000 (off by 0x210000) -- instead of
the real load base 0x80210000. Those wrong RVAs look plausible but point
0x2000000 / 0x210000 away from the real symbol.

Where a line states BOTH a full absolute `0xffffffff8xxxxxxx` and a labelled RVA
and the subtraction does not hold, this tool fails -- UNLESS the line is visibly
DOCUMENTING that divergence (it carries a reconciliation marker such as
"recomputed", "source states", "DISCREPANCY", "base `0x82210000`", "reconcile"),
in which case the mismatch is intentional prose and is counted as "documented",
not failed. This mirrors the KNOWN_DIVERGENCES pattern in tools/test_abi_constants.py:
a documented, source-of-truth-preserving note is allowed; a silent wrong value is not.

The tool proves nothing about hardware, sends nothing anywhere, and reads only
committed docs. Offline, read-only.

Scope / precision rules (kept tight to avoid false positives):
  * An "absolute" is only the full sign-extended form 0xffffffff8xxxxxxx. Bare
    low-32 forms (0x82e36fe0) are NOT treated as absolutes -- they are ambiguous
    with RVAs and appear inside subtraction prose.
  * An RVA on the line is taken from one of three shapes: the word "RVA" (or
    "-> RVA") immediately before a 0x value; a markdown table cell immediately
    after the absolute (`| 0xffffffff8.. | 0xRVA |`); or the explicit
    "0xffffffff80210000 + 0xRVA" base-plus form.
  * Only lines with EXACTLY one distinct absolute and EXACTLY one distinct RVA
    candidate are arithmetic-checked. A line with several RVAs (e.g. a table
    cell plus a reconciliation note quoting the old value) is ambiguous; if it
    carries a marker it is "documented", otherwise it is reported as "multi"
    (informational, never a failure) so nothing is silently cross-paired.

Exit status with --check: 0 if every arithmetic-checked line satisfies the
identity (documented divergences and multi-value lines do not fail); 1 if any
un-documented, un-allowlisted line violates it.
"""
import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEXT_BASE = 0x80210000  # low 32 bits of the unslid text base 0xffffffff80210000

# The 14.22 UNSLID kernel image window (low 32 bits). This tool checks ONLY the
# 14.22 unslid identity abs - 0x80210000 == RVA, so absolutes must lie inside the
# unslid image. The corpus's other absolutes are KASLR-SLID runtime addresses
# from live 14.10 captures, which use their own consistent per-capture base (e.g.
# 0xffffffff8a9c0000, so VA - 0x8a9c0000 == RVA) and must NOT be measured against
# 0x80210000. Empirically the unslid image spans low32 top-bytes 0x80..0x84 (the
# highest 14.22 global seen is rootvnode 0x8404b510), and the slid 14.10 cluster
# begins at 0x8a000000 with only round-number outliers between -- a clean gap, so
# [0x80210000, 0x85000000) selects exactly the unslid image and nothing slid.
IMAGE_LO = 0x80210000
IMAGE_HI = 0x85000000

# Doc trees scanned, recursively. Kept to the dirs that actually carry kernel
# address arithmetic; scanning the whole repo would pull in unrelated hex.
DOC_GLOBS = [
    ("findings", "**/*.md"),
    ("kernel-recon", "**/*.md"),
]

# Full sign-extended absolute: 0xffffffff8 followed by 7 more hex nibbles.
ABS = re.compile(r"0xffffffff8[0-9a-fA-F]{7}")
# RVA explicitly labelled with the word RVA just before the value.
RVA_LABELED = re.compile(r"RVA[^0-9A-Za-z]{0,4}`?\(?`?(0x[0-9a-fA-F]{5,8})\b")
# Markdown table cell: absolute, then a `|` boundary, then the RVA cell.
TABLE_ROW = re.compile(r"0xffffffff8[0-9a-fA-F]{7}`?\s*\|\s*`?(0x[0-9a-fA-F]{5,8})\b")
# Explicit base-plus form: 0xffffffff80210000 + 0xRVA
BASE_PLUS = re.compile(
    r"0xffffffff80210000`?[^0-9A-Za-z]{0,8}\+\s*`?(0x[0-9a-fA-F]{5,8})\b"
)

# Lowercase substrings that mark a line as DOCUMENTING a divergence rather than
# asserting a (wrong) equality. Chosen from the actual reconciliation vocabulary
# in kernel-recon/OFFSETS_14.22_AND_1400_PORT.md and KASLR_OFFSETS_POINTERS_GUIDE.md
# and the dated fork-correction notes. Deliberately excludes the bare word "match"
# (a positive "RVA matches source" must stay arithmetic-checked, not skipped).
DISCREPANCY_MARKERS = (
    "discrepancy",
    "recomput",          # recomputed / recompute
    "reconcile",
    "source states",
    "states rva",
    "base `0x82210000`",
    "base 0x82210000",
    "0xffffffff82210000",
    "0xffffffff80000000",
    "not the load base",
    "does not match",
    "do not match",
    "doesn't match",
    "not match",         # covers "do NOT match" / "does NOT match"
    "not `0x",           # "NOT `0x15B9E38` as this cell..."
    "differs by",
    "base-confus",       # base-confused / base-confusion
    "re-derive",
    "stale",
    "corrected",
    "previously",
    "was `0x",
    "were `0x",
    "demonstrably",
    "non-load-base",
    "wrong base",
)

# Residual allowlist for a non-marker line whose abs<->RVA pairing is a known,
# intentional divergence that cannot carry a prose marker (e.g. a terse data
# line). Keyed by (relpath, absolute_hex_lower, stated_rva_hex_lower). Empty:
# every real divergence in the corpus carries a prose marker instead.
KNOWN_DIVERGENCES = {
    # ("some/doc.md", "0xffffffff........", "0x......"): "why it is tolerated",
}

# The five base-confusion-prone globals, with their committed absolutes and the
# CORRECT load-base RVA. Used only by --report to show where each known wrong
# literal still (legitimately) appears in reconciliation prose. Not a gate.
CANONICAL = {
    "rootvnode": (0xFFFFFFFF8404B510, 0x3E3B510, 0x1E3B510),
    "pidhashtbl": (0xFFFFFFFF837C9E38, 0x35B9E38, 0x15B9E38),
    "allproc": (0xFFFFFFFF837C9EA0, 0x35B9EA0, 0x15B9EA0),
    "prison0": (0xFFFFFFFF82E36FE0, 0x2C26FE0, None),
    "__stack_chk_guard": (0xFFFFFFFF83B5C310, 0x394C310, 0x39AC310),
}


def _iter_docs():
    for top, pat in DOC_GLOBS:
        base = ROOT / top
        if not base.is_dir():
            continue
        for doc in sorted(base.glob(pat)):
            if doc.is_file():
                yield doc


def scan():
    """Walk the doc trees and classify every line that states an absolute+RVA.

    Returns (checked, failures, documented, multi, allowlisted):
      checked      list of (rel, ln, abs, rva) that satisfy the identity
      failures     list of (rel, ln, abs, rva, computed) that violate it with
                   no marker and no allowlist entry
      documented   list of (rel, ln) marker lines that carried an abs+RVA
      multi        list of (rel, ln, [abs...], [rva...]) ambiguous, no marker
      allowlisted  list of (rel, ln, abs, rva) tolerated via KNOWN_DIVERGENCES
    """
    checked, failures, documented, multi, allowlisted = [], [], [], [], []
    for doc in _iter_docs():
        rel = doc.relative_to(ROOT).as_posix()
        for ln, line in enumerate(
            doc.read_text(encoding="utf-8", errors="replace").splitlines(), 1
        ):
            abss = sorted(
                a
                for a in {int(m, 16) for m in ABS.findall(line)}
                if IMAGE_LO <= (a & 0xFFFFFFFF) < IMAGE_HI
            )
            rvas = sorted(
                {int(m, 16) for m in RVA_LABELED.findall(line)}
                | {int(m, 16) for m in TABLE_ROW.findall(line)}
                | {int(m, 16) for m in BASE_PLUS.findall(line)}
            )
            if not abss or not rvas:
                continue
            low = line.lower()
            is_marker = any(mk in low for mk in DISCREPANCY_MARKERS)
            if is_marker:
                documented.append((rel, ln))
                continue
            if len(abss) != 1 or len(rvas) != 1:
                multi.append((rel, ln, abss, rvas))
                continue
            a, r = abss[0], rvas[0]
            computed = (a & 0xFFFFFFFF) - TEXT_BASE
            if computed == r:
                checked.append((rel, ln, a, r))
            elif (rel, f"0x{a:x}", f"0x{r:x}") in KNOWN_DIVERGENCES:
                allowlisted.append((rel, ln, a, r))
            else:
                failures.append((rel, ln, a, r, computed))
    return checked, failures, documented, multi, allowlisted


def summary():
    """One canonical line describing the current result.

    Embedded verbatim in the report doc so a test can assert the two stay in
    step: if the corpus changes the counts or introduces a failure, the line
    changes and the report must be regenerated.
    """
    checked, failures, documented, multi, allowlisted = scan()
    return (
        f"{len(checked)} absolute<->RVA line(s) arithmetic-checked across "
        f"findings/**/*.md and kernel-recon/**/*.md; {len(failures)} "
        f"un-documented violation(s); {len(documented)} documented divergence "
        f"line(s); {len(multi)} multi-value line(s); {len(allowlisted)} "
        f"allowlisted. Identity: (absolute & 0xffffffff) - 0x80210000 == RVA."
    )


def main(argv=None):
    ap = argparse.ArgumentParser(description="absolute<->RVA arithmetic cross-check")
    ap.add_argument(
        "--check",
        action="store_true",
        help="exit non-zero if any un-documented line violates the identity",
    )
    ap.add_argument(
        "--report",
        action="store_true",
        help="print where each known base-confused literal still appears",
    )
    args = ap.parse_args(argv)

    checked, failures, documented, multi, allowlisted = scan()

    if args.check:
        if failures:
            print(f"FAIL: {len(failures)} absolute<->RVA line(s) violate the identity:")
            for rel, ln, a, r, computed in failures:
                print(
                    f"  {rel}:{ln}  abs=0x{a:x} stated RVA=0x{r:x} but "
                    f"(abs & 0xffffffff) - 0x80210000 = 0x{computed:x}"
                )
            return 1
        print(
            f"OK: {len(checked)} absolute<->RVA line(s) satisfy "
            f"(abs & 0xffffffff) - 0x80210000 == RVA; "
            f"{len(documented)} documented divergence line(s), "
            f"{len(multi)} multi-value line(s), {len(allowlisted)} allowlisted."
        )
        return 0

    if args.report:
        print(summary() + "\n")
        print("Known base-confused literals and where they still appear:")
        for name, (a, good, bad) in CANONICAL.items():
            if bad is None:
                print(f"  {name}: absolute 0x{a:x} -> RVA 0x{good:x} (no wrong variant)")
                continue
            needle = f"0x{bad:x}"  # lowercase both sides so 0x1E3B510 == 0x1e3b510
            hits = []
            for doc in _iter_docs():
                rel = doc.relative_to(ROOT).as_posix()
                for ln, line in enumerate(
                    doc.read_text(encoding="utf-8", errors="replace").splitlines(), 1
                ):
                    if needle in line.lower():
                        hits.append(f"{rel}:{ln}")
            print(
                f"  {name}: correct 0x{good:x}, base-confused 0x{bad:x} "
                f"appears at {len(hits)} line(s): {', '.join(hits) if hits else '(none)'}"
            )
        return 0

    print(f"Arithmetic-checked (identity holds): {len(checked)}")
    print(f"Un-documented violations:            {len(failures)}")
    print(f"Documented divergence lines:         {len(documented)}")
    print(f"Multi-value lines (informational):   {len(multi)}")
    print(f"Allowlisted:                         {len(allowlisted)}\n")
    for rel, ln, a, r, computed in failures:
        print(f"VIOLATION {rel}:{ln}  abs=0x{a:x} stated=0x{r:x} computed=0x{computed:x}")
    if not failures:
        print("(no un-documented violations)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
