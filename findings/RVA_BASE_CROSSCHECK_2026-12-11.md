# Absolute ↔ RVA base cross-check (14.22 unslid)

**Date:** 2026-12-11
**Tool:** `tools/rva_base_crosscheck.py` (+ `tools/test_rva_base_crosscheck.py`)
**Grade:** [M] for the arithmetic (deterministic, re-runnable); documentation
consistency only — proves nothing about hardware, sends nothing anywhere, reads
only committed docs. Offline.

## What this checks

The 14.22 kernel is linked at unslid text base `0xffffffff80210000`, so for every
global the identity

```
(absolute_VA & 0xffffffff) - 0x80210000 == RVA
```

must hold. This is the third consistency axis in the `tools/` family, completing
the triangle around the kernel address data:

| Tool | Direction |
|---|---|
| `tools/kernel_symbol_crosscheck.py` | address → name |
| `tools/kernel_name_addr_crosscheck.py` | name → address |
| `tools/rva_base_crosscheck.py` (this) | absolute ↔ RVA (the arithmetic) |

## The bug class it guards against: base confusion

Run 17 finding F17-3 identified a recurring documentation bug: an RVA computed
against the **wrong** base. Two wrong bases recur in the corpus:

- `0x82210000` (off by `0x2000000`): gives `0x1...` / `0x15...` where the correct
  load-base subtraction gives `0x3...` / `0x35...`. Affected rootvnode, pidhashtbl,
  allproc.
- `0x80000000` (off by `0x210000`): e.g. `sysctl_handle_int` stated `0x478758`
  where the load base gives `0x268758`, and the `vm.phys_segs` segment base once
  stated `0x392D9A0` where the load base gives `0x371D9A0`.

The wrong RVAs look plausible but point `0x2000000` / `0x210000` away from the real
symbol — a silent, exploit-breaking error if copied into a KASLR-slide computation.

## Scope: 14.22 unslid only

The identity applies **only** to 14.22 *unslid* image addresses. The corpus also
contains many KASLR-*slid* runtime absolutes from live 14.10 captures, which use
their own consistent per-capture base (e.g. `0xffffffff8a9c0000`, so
`VA - 0x8a9c0000 == RVA`) and must not be measured against `0x80210000`.
Empirically the unslid 14.22 image occupies low-32 top-bytes `0x80`–`0x84` (the
highest 14.22 global is rootvnode `0x8404b510`); the slid 14.10 cluster begins at
`0x8a000000`. There is a clean gap between, so the tool restricts "absolute" to
the window `[0x80210000, 0x85000000)` — exactly the unslid image, nothing slid.
This is why the first draft's 23 "violations" (all in `*_14_10*` evidence files)
were false positives and are correctly excluded.

## Classification rules

- A line that **documents** a divergence (carries a reconciliation marker such as
  "recomputed", "source states", "DISCREPANCY", "base `0x82210000`", "reconcile",
  "corrected", "not `0x…`") is counted as *documented*, never failed — the mismatch
  there is intentional prose. This mirrors the `KNOWN_DIVERGENCES` allowlist pattern
  in `tools/test_abi_constants.py`.
- A non-marker line with exactly one absolute and one labelled RVA is
  arithmetic-checked; a mismatch fails the gate.
- A non-marker line with several candidate RVAs (e.g. a table cell plus a quoted
  old value, or ioctl request codes mis-shaped like RVAs) is *multi* —
  informational, never failed, so nothing is silently cross-paired. All current
  multi lines were hand-audited (see below).

## Corrections applied this run (each with a dated in-place note)

Per the fork's standing rule, wrong values are corrected with a dated note that
preserves the old value and shows the arithmetic — never silently rewritten.

1. **`findings/state/DISCOVERIES.md`** — rootvnode `0x1E3B510`→`0x3E3B510`;
   pidhashtbl `0x15B9E38`→`0x35B9E38`; allproc `0x15B9EA0`→`0x35B9EA0`.
2. **`findings/state/STATUS.md`** — same three (the "Key kernel addresses" list).
3. **`kernel-recon/KASLR_OFFSETS_POINTERS_GUIDE.md`** — the pidhashtbl and allproc
   Note cells wrongly asserted "matches subtraction"; corrected to flag the
   discrepancy (`0x837c9e38 - 0x80210000 = 0x35B9E38`, not `0x15B9E38`), matching
   the rootvnode row. Ported-doc fork correction.
4. **`findings/state/STATE.md`** (surfaced by this tool during the multi-line
   audit) — the maxcpus OID base VA was written `0xffffffff82b0f8c0`, inconsistent
   with its own base RVA `0x290f8c0` by `0x10000`. Under the doc's own text base
   `0x80210000` (the base its handler arithmetic uses) the VA is `0xffffffff82b1f8c0`,
   matching `kernel-recon/OFFSETS_14.22_AND_1400_PORT.md:50`. A `b0`→`b1` typo; the
   RVA was correct. The separate runtime data pointer `0xffffffff82b0f7f0` on the
   next line is not RVA-derived and was left unchanged.

After these, **every** base-confused literal remaining in the tree sits in a
reconciliation / history / dated-correction context (verified via `--report`);
no raw uncorrected value remains.

## Result

```
28 absolute<->RVA line(s) arithmetic-checked across findings/**/*.md and kernel-recon/**/*.md; 0 un-documented violation(s); 12 documented divergence line(s); 6 multi-value line(s); 0 allowlisted. Identity: (absolute & 0xffffffff) - 0x80210000 == RVA.
```

All 28 checked lines satisfy the identity; the 12 documented lines are genuine
reconciliation notes; the 6 multi lines were hand-audited (three are ioctl
request codes mis-shaped as RVAs in `agent_ioctl_pass2.md`; one is a correct
base-plus line; one is a correct prose line; one was the STATE.md typo now fixed).

## Running

```
python3 tools/rva_base_crosscheck.py --check     # gate: exit 0 clean, 1 on an un-documented violation
python3 tools/rva_base_crosscheck.py             # default: category counts + any violations
python3 tools/rva_base_crosscheck.py --report    # where each known base-confused literal still appears
python3 -m unittest tools.test_rva_base_crosscheck
```

Registered in `tools/verify_offline.py` SAFE_TEST_MODULES and the expected tuple
in `tests/test_offline_verification.py` (both sorted).
