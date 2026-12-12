# Phase-D minimal payload — clean socket/sendto/nanosleep batch (2026-12-12)

A staged alternate POC payload for a **clean Phase-D (claim C) console test**:
`exploit/poc/payload_phase_d_min.js`, gated by `tools/test_payload_phase_d_min.py`.

## Why

The shipped `exploit/poc/payload.js` `poc_run()` is the "V11 RAGE" batch: it leads
with **mmap-RWX at a fixed address → self-written SGDT execute → GDT load/store
gadgets**, and only then does `socket`/`sendto`/`nanosleep`. Running it to test
claim C ("real syscalls driven from the ROP chain + UDP exfil") also implicitly
tests the contested W^X / RWX-execution path, and a crash in those early steps
would stop the clean syscalls from ever executing. It also sprays `sendto` across
a hard-coded fd list to a hard-coded private LAN address with no easy way to retarget.

`payload_phase_d_min.js` is a strict **subset**: socket(97) → sendto(133)×N →
nanosleep(240), nothing else. No mmap(RWX), no SGDT, no GDT gadgets, no IPMI call,
and it needs no load gadget (so it is not 14.00-only). The exfil target is a
config block. Running it measures exactly the three syscalls and the datagrams.

## It does not change the live chain

The host serves `document/en/ps5/src/poc/payload.js` only; this file sits beside
the source-of-record `exploit/poc/payload.js` and is never loaded until a human
swaps it in. The shipped chain's behaviour is unchanged. Whether the batch fires
on hardware is **console-dependent and unproven** — nothing here is graded above
`[R]` without a committed raw beacon log.

## How to use (guided Phase-D run)

1. Replace the **served** `document/en/ps5/src/poc/payload.js` (John's host copy)
   with this file, or paste its `poc_run` / `poc_run_phase_d_min` into it. Restart
   `host.py` (it snapshots the served JS at start).
2. Edit `PHASE_D_CONFIG` at the top: `dst_ip` / `dst_port` to your `udp_analyzer`
   host:port; `marker` to any identifiable string.
3. Start `exploit/host/udp_analyzer.py` bound to that host:port, then run the chain.

### The fd convergence (two runs)

The batch model builds the static call list before any call executes, so the
socket fd is **not** known when `sendto` is built. `socket()` is the first POC
call, so its return (the fd) is exactly what the **`POC ret=0x..`** beacon logs.
- Run 1: `fds` is a small guess (`[4,5,6,16]`); note the fd from `POC ret=`.
- Run 2: set `PHASE_D_CONFIG.fds=[<that fd>]` for a clean, single-fd send.

## What to capture → what it grades

Capture the raw `--log` beacon file (with the `LOG [+] Agent:` firmware line) **and**
the `udp_analyzer` output/pcap. The upgrade condition for claim C
(`socket`/`sendto`/`nanosleep`): the beacon shows `POC ret=` executed (a real fd,
not the `0xdeadbeef` sentinel) **and** `udp_analyzer` receives the `marker`
datagrams at the configured host:port. With both committed, a later offline
session can move those specific syscalls from REFUTED/`[R]` to `[M]`. A `POC ret=`
with no datagrams received means the syscall returned but the send did not land —
record it as `[R]` and iterate the fd. This payload deliberately says **nothing**
about `mmap` RWX execution; that remains the RAGE batch's separate, contested claim.

## Verified structure (offline)

`tools/test_payload_phase_d_min.py` pins, under Node: the built list is exactly
`[97, 133…, 240]`; every call goes through the syscall wrapper (no gadget
address); `socket` args `[2,2,0]`; `sendto` carries `(fd, buf, len, 0, sa, 16)`;
the `sockaddr_in` is `sin_len=16, AF_INET, <network-order port>, <ip octets>` and
changes with the config; and no `477`/`622`/gadget token appears in the file.
