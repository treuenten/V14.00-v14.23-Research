# Kernel name→address cross-check (2026-12-11, offline)

`kernel-recon/symbols_named_14.22.csv` (8,319 named functions, ported from
upstream `e7f02fe5` on 2026-12-11) is a curated 14.22 symbol table mapping
`address,size,name,stock_freebsd,module`. This check is the **complementary
axis** to `tools/kernel_symbol_crosscheck.py`:

- `kernel_symbol_crosscheck.py` goes **address → name**: it resolves the
  `func_0x…` / `sub_<HEX8>` address tokens in the docs against the IDA-style
  auto-generated list `findings/kernel-14.22-function-names.tsv` (#358).
- `kernel_name_addr_crosscheck.py` (this check) goes **name → address**:
  wherever a doc makes an explicit assertion of the form `` `symbol` = `0x…` ``,
  `` `symbol` @ `0x…` `` or `` `symbol` (`0x…`) ``, it confirms the asserted
  address is one the curated table actually gives for that symbol.

A disagreement would be a documentation inconsistency (a typo or a stale copy),
not a new runtime claim. This tool reads committed files only; it proves nothing
about hardware and sends nothing anywhere.

## Result

29 distinctive name->address citations checked across findings/kernel/*.md and kernel-recon/*.md; 0 disagreement(s) against kernel-recon/symbols_named_14.22.csv (8319 named symbols).

Every explicit `name = address` / `name @ address` / `name(address)` citation in
`findings/kernel/*.md` and `kernel-recon/*.md`, for a distinctive symbol present
in the curated table, resolves to an address the table lists for that symbol.
The citations span the exploit-relevant docs — the AF_ROUTE leak path
(`route_output`, `rtsock_routemsg`, `lltable_sysctl_dumparp`), the IPMI H5
surface (`sys_ipmimgr_call`, `ipmi_copyin_params`, the `ipmi_*_kid` set), and the
agent-ioctl handlers (`luke_*`, `set_device_info_for_eve`, `id_*`) — so this is a
substantive consistency guarantee, not a vacuous pass.

This is a clean negative result: the symbolic name↔address citations are
**internally consistent** with the curated table as committed. No doc was
rewritten; nothing was downgraded. The value is the pinned regression guard
(below) that catches future drift.

## Scope and precision rules

The matcher is kept deliberately tight so that prose never produces a false
"mismatch":

- **Only `=`, `@`, and `(` bind a name to an address.** The word "at" is
  **excluded on purpose.** In these docs "calls X at `0x…`" / "returns at `0x…`"
  denotes a *call-site / instruction* address, not a function entry. For example
  `findings/kernel/assembly_followup_1422_2026-12-04.md:14` reads "Cleanup calls
  `id_wlock` at `0xffffffff805bb492`" — that is the address of the call
  instruction (the next instructions sit at `…5bb4a1`, `…5bb4a4`, `…5bb4bc`),
  whereas `id_wlock`'s entry is `0xffffffff805a2e90`. Binding "at" would misread
  every such locator as a false entry assertion.
- **No comma or semicolon between the name and the address.** Comma-separated
  lists like `a = 0x.., b = 0x.., c = 0x..` are common (e.g.
  `kernel-recon/BUG_SURFACE.md:71` lists the five `ipmi_*_kid` entries on one
  line); requiring adjacency keeps one item's address from cross-matching the
  next item's name.
- **Only distinctive names are checked:** an underscore, length ≥ 8, and not a
  short common library name (`lookup`/`wakeup`/`memcpy`/…). Generic names recur
  at many addresses and are not reliably one-to-one in the curated table.

## Pinned regression guard

`tools/kernel_name_addr_crosscheck.py --check` exits non-zero on any
name→address disagreement. It is wired into `tools/verify_offline.py` and
`python3 -m unittest tests.test_offline_verification` via
`tools/test_kernel_name_addr_crosscheck.py`, which also pins a representative set
of citations (the AF_ROUTE and `ipmi_*_kid` symbols) present-and-correct and
enforces a coverage floor so the check cannot silently become vacuous. If a doc
later asserts a symbol at the wrong address, or the curated table moves a pinned
symbol, the suite fails and forces a dated re-review — it never silently
rewrites either side.
