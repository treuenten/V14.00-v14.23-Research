#!/usr/bin/env python3
"""Check files for data that must be scrubbed before it is committed.

The repository is public, so captures, probes and notes must not carry the
researcher's network layout, hardware identifiers, contact details or
credentials (see "Scrub checklist" in CONTRIBUTING.md).  This checker finds
the machine-detectable part of that list:

* ``ipv4``   -- a public or private-LAN (RFC 1918, CGNAT) host address.
                Documentation ranges (RFC 5737: 192.0.2.0/24,
                198.51.100.0/24, 203.0.113.0/24), loopback, link-local,
                multicast and benchmark ranges are fine, as are .0/.255
                (network/broadcast, and the usual shape of RGBA byte dumps)
                and dotted strings with zero-padded parts (version numbers
                such as ``14.10.00.03``).
* ``mac``    -- a MAC address that is not all-zero, broadcast or a placeholder.
* ``email``  -- an address outside the placeholder and public-list domains.
* ``secret`` -- private-key blocks and well-known token formats (GitHub,
                AWS, Slack, Discord webhooks).

It cannot see URLs of private hosts, PSN account names or console serials:
those stay on the manual checklist.

A line that must keep a flagged value (for example a synthetic address a probe
uses on purpose) can carry the marker ``scrub:ok`` to suppress findings on
that line.  Prefer a documentation-range address instead wherever possible.

Usage::

    python tools/scrub_check.py              # every git-tracked file
    python tools/scrub_check.py --staged     # files staged for commit
    python tools/scrub_check.py PATH [...]   # explicit files or directories

Exit status is 0 when nothing is flagged, 1 when something is, 2 on usage
errors.
"""

from __future__ import annotations

import argparse
import bisect
from dataclasses import dataclass
import ipaddress
from pathlib import Path
import re
import subprocess
import sys
from typing import Iterable, Iterator, Sequence


ROOT = Path(__file__).resolve().parents[1]
SUPPRESS_MARKER = "scrub:ok"
BINARY_SNIFF_BYTES = 8192

# Public addresses that identify nobody: well-known anycast resolvers used as
# DNS upstreams or reachability targets, and conventional placeholders.
ALLOWED_IPV4 = frozenset({
    "1.1.1.1", "1.0.0.1",          # Cloudflare resolver
    "8.8.8.8", "8.8.4.4",          # Google resolver
    "9.9.9.9",                     # Quad9 resolver
    "1.2.3.4", "5.6.7.8",          # placeholder literals in tests
    "10.99.99.99",                 # synthetic route target in probe 102b
})

# RFC 1918 private ranges plus RFC 6598 shared (CGNAT) space: not globally
# routable, but they still map the researcher's own network.
LAN_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
))

ALLOWED_MACS = frozenset({
    "00:00:00:00:00:00",
    "ff:ff:ff:ff:ff:ff",
    "aa:bb:cc:dd:ee:ff",
    "de:ad:be:ef:00:00",
})
PLACEHOLDER_MAC_PREFIXES = ("00:11:22:33:44:",)

ALLOWED_EMAIL_DOMAINS = frozenset({
    "example.com", "example.org", "example.net",
    "users.noreply.github.com", "noreply.github.com",
    "freebsd.org",                 # public security-announce lists
    "a.com",                       # URL-parser test placeholder
})

# Test files whose subject is address validation: their literals are inputs,
# not leaks.  Keep this list short and specific.
PATH_ALLOWED_KINDS = {
    "tools/test_vps_setup.py": frozenset({"ipv4"}),
    "tools/test_scrub_check.py": frozenset({"ipv4", "mac", "email", "secret"}),
}

# The patterns carry no lookarounds (those make CPython's matcher try every
# offset of a 30 MB archive slowly); the boundary checks below do that work
# only for the few candidates that match.
# They also start with a literal character, which the matcher can search for
# quickly: the IPv4 pattern matches ".b.c.d" and the first octet is read back
# by hand, likewise the first byte of a MAC address.
IPV4_TAIL_RE = re.compile(r"\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})")
MAC_TAIL_RES = tuple(
    re.compile(re.escape(sep) + re.escape(sep).join(["[0-9A-Fa-f]{2}"] * 5))
    for sep in ":-"
)
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
EMAIL_LOCAL_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-")
EMAIL_DOMAIN_RE = re.compile(r"((?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24})\b")
NEWLINE_RE = re.compile(r"\n")
SECRET_PATTERNS = (
    # (label, literals of which one must occur in the file, pattern)
    ("private key block", ("PRIVATE KEY",), re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")),
    ("GitHub token", ("gh", "github_pat_"), re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("AWS access key id", ("AKIA", "ASIA"), re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", ("xox",), re.compile(r"xox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Discord webhook", ("/api/webhooks/",), re.compile(
        r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+")),
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    kind: str
    value: str

    def render(self) -> str:
        return f"{self.path}:{self.line}: {self.kind}: {self.value}"


def _ipv4_flagged(octets: Sequence[str]) -> bool:
    if any(len(part) > 1 and part.startswith("0") for part in octets):
        return False                      # zero-padded: a version, not an address
    values = [int(part) for part in octets]
    if any(value > 255 for value in values):
        return False
    if values[3] in (0, 255):
        return False                      # network / broadcast / RGBA bytes
    text = ".".join(octets)
    if text in ALLOWED_IPV4:
        return False
    address = ipaddress.ip_address(text)
    if address.is_multicast or address.is_reserved:
        return False
    if any(address in network for network in LAN_NETWORKS):
        return True
    return address.is_global


def _mac_flagged(value: str) -> bool:
    normal = value.lower().replace("-", ":")
    if normal in ALLOWED_MACS:
        return False
    if normal.startswith(PLACEHOLDER_MAC_PREFIXES):
        return False
    return len(set(normal.split(":"))) > 1   # one repeated byte is filler


def _email_flagged(domain: str) -> bool:
    domain = domain.lower()
    return not any(domain == allowed or domain.endswith("." + allowed)
                   for allowed in ALLOWED_EMAIL_DOMAINS)


def _is_word(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _ipv4_hits(text: str) -> Iterator[tuple[int, str]]:
    for match in IPV4_TAIL_RE.finditer(text):
        dot, end = match.span()
        start = dot
        while start > 0 and dot - start < 3 and text[start - 1].isdigit():
            start -= 1
        if start == dot:
            continue                       # no first octet
        before = text[start - 1] if start else ""
        after = text[end:end + 2]
        if before and (_is_word(before) or before == "."):
            continue                       # tail of a longer number or dotted run
        if after and (_is_word(after[0]) or (after[0] == "." and after[1:2].isdigit())):
            continue                       # head of a longer dotted run (OIDs, versions)
        octets = (text[start:dot],) + match.groups()
        if _ipv4_flagged(octets):
            yield start, text[start:end]


def _mac_hits(text: str) -> Iterator[tuple[int, str]]:
    for pattern in MAC_TAIL_RES:
        for match in pattern.finditer(text):
            tail, end = match.span()
            start = tail - 2
            if start < 0 or not (text[start] in HEX_DIGITS and text[start + 1] in HEX_DIGITS):
                continue
            before = text[start - 1] if start else ""
            after = text[end] if end < len(text) else ""
            if before and (_is_word(before) or before in ":-"):
                continue
            if after and (_is_word(after) or after in ":-"):
                continue
            value = text[start:end]
            if _mac_flagged(value):
                yield start, value


def _email_hits(text: str) -> Iterator[tuple[int, str]]:
    at = text.find("@")
    while at != -1:
        start = at
        while start > 0 and at - start < 64 and text[start - 1] in EMAIL_LOCAL_CHARS:
            start -= 1
        domain = EMAIL_DOMAIN_RE.match(text, at + 1)
        if start < at and domain and _email_flagged(domain.group(1)):
            yield start, text[start:domain.end()]
        at = text.find("@", at + 1)


def scan_text(text: str, path: str = "<text>") -> list[Finding]:
    """Return every finding in ``text``; ``path`` selects per-file allowances."""
    allowed_kinds = PATH_ALLOWED_KINDS.get(path.replace("\\", "/"), frozenset())
    hits: list[tuple[int, str, str]] = []          # (offset, kind, value)
    if "ipv4" not in allowed_kinds and "." in text:
        hits.extend((offset, "ipv4", value) for offset, value in _ipv4_hits(text))
    if "mac" not in allowed_kinds and (":" in text or "-" in text):
        hits.extend((offset, "mac", value) for offset, value in _mac_hits(text))
    if "email" not in allowed_kinds and "@" in text:
        hits.extend((offset, "email", value) for offset, value in _email_hits(text))
    if "secret" not in allowed_kinds:
        for label, literals, pattern in SECRET_PATTERNS:
            if any(literal in text for literal in literals):
                hits.extend((m.start(), "secret", label) for m in pattern.finditer(text))
    if not hits:
        return []

    newlines = [m.start() for m in NEWLINE_RE.finditer(text)]
    findings: list[Finding] = []
    seen: set[tuple[int, str, str]] = set()
    for offset, kind, value in sorted(hits):
        index = bisect.bisect_left(newlines, offset)
        line_start = newlines[index - 1] + 1 if index else 0
        line_end = newlines[index] if index < len(newlines) else len(text)
        if SUPPRESS_MARKER in text[line_start:line_end]:
            continue
        key = (index + 1, kind, value)
        if kind == "secret" and key in seen:
            continue                               # one report per token type per line
        seen.add(key)
        findings.append(Finding(path, index + 1, kind, value))
    return findings


def scan_file(path: Path, display: str | None = None) -> list[Finding]:
    """Scan one file; binary files (a NUL byte near the start) are skipped."""
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if b"\0" in data[:BINARY_SNIFF_BYTES]:
        return []
    return scan_text(data.decode("utf-8", errors="replace"), display or str(path))


def _git_paths(root: Path, staged: bool) -> list[str]:
    if staged:
        cmd = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"]
    else:
        cmd = ["git", "ls-files", "-z"]
    proc = subprocess.run(cmd, cwd=root, capture_output=True, check=True)
    return [p for p in proc.stdout.decode("utf-8", errors="replace").split("\0") if p]


def _expand(paths: Iterable[str], root: Path) -> Iterator[tuple[Path, str]]:
    for raw in paths:
        path = Path(raw)
        full = path if path.is_absolute() else root / path
        if full.is_dir():
            for child in sorted(full.rglob("*")):
                if child.is_file() and ".git" not in child.parts:
                    yield child, _display(child, root)
        elif full.is_file():
            yield full, _display(full, root)


def _display(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def scan_paths(paths: Iterable[str], root: Path = ROOT) -> list[Finding]:
    findings: list[Finding] = []
    for full, display in _expand(paths, root):
        findings.extend(scan_file(full, display))
    return findings


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("paths", nargs="*", help="files or directories (default: all tracked files)")
    parser.add_argument("--staged", action="store_true", help="scan only files staged for commit")
    args = parser.parse_args(argv)
    if args.staged and args.paths:
        parser.error("--staged takes no paths")

    if args.paths:
        paths = args.paths
    else:
        try:
            paths = _git_paths(ROOT, args.staged)
        except (OSError, subprocess.CalledProcessError) as exc:
            print(f"scrub_check: cannot list git files: {exc}", file=sys.stderr)
            return 2

    findings = scan_paths(paths)
    for finding in findings:
        print(finding.render())
    if findings:
        print(f"scrub_check: {len(findings)} finding(s). Scrub them, use a documentation "
              f"address (203.0.113.x), or mark a deliberate value with '{SUPPRESS_MARKER}'.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
