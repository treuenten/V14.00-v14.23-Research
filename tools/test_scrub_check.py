#!/usr/bin/env python3
"""Tests for tools/scrub_check.py."""

import contextlib
import io
from pathlib import Path
import subprocess
import tempfile
import unittest

from tools import scrub_check


def kinds(text, path="notes.md"):
    return [(f.kind, f.value) for f in scrub_check.scan_text(text, path)]


class Ipv4Tests(unittest.TestCase):
    def test_public_and_lan_hosts_are_flagged(self):
        self.assertEqual(kinds("console at 192.168.1.42 via 81.2.69.160"),
                         [("ipv4", "192.168.1.42"), ("ipv4", "81.2.69.160")])
        self.assertEqual(kinds("host 10.0.0.7"), [("ipv4", "10.0.0.7")])
        self.assertEqual(kinds("cgnat 100.64.3.9"), [("ipv4", "100.64.3.9")])

    def test_documentation_and_local_ranges_pass(self):
        text = ("ps5 203.0.113.21 host 198.51.100.4 alt 192.0.2.10 "
                "lo 127.0.0.1 ll 169.254.1.1 mc 224.0.0.251 any 0.0.0.0")
        self.assertEqual(kinds(text), [])

    def test_network_broadcast_and_rgba_bytes_pass(self):
        self.assertEqual(kinds("subnet 10.0.0.0/24 px 128.128.128.255"), [])

    def test_zero_padded_versions_pass(self):
        self.assertEqual(kinds("firmware 14.10.00.03"), [])

    def test_longer_dotted_runs_are_not_addresses(self):
        self.assertEqual(kinds("oid 1.3.6.1.4.1.311 build 12.34.56.78.90"), [])

    def test_allowlisted_resolvers_pass(self):
        self.assertEqual(kinds("dns 8.8.8.8 and 1.1.1.1"), [])

    def test_out_of_range_octets_pass(self):
        self.assertEqual(kinds("value 300.1.2.3"), [])


class MacTests(unittest.TestCase):
    def test_real_looking_mac_is_flagged(self):
        self.assertEqual(kinds("ether f8:46:1c:0a:9b:3e"),
                         [("mac", "f8:46:1c:0a:9b:3e")])
        self.assertEqual(kinds("ether F8-46-1C-0A-9B-3E"),
                         [("mac", "F8-46-1C-0A-9B-3E")])

    def test_placeholders_and_filler_pass(self):
        text = ("00:00:00:00:00:00 ff:ff:ff:ff:ff:ff AA:BB:CC:DD:EE:FF "
                "00:11:22:33:44:10 41:41:41:41:41:41")
        self.assertEqual(kinds(text), [])

    def test_mixed_separators_and_longer_runs_pass(self):
        self.assertEqual(kinds("f8:46-1c:0a:9b:3e 01:02:03:04:05:06:07"), [])


class EmailTests(unittest.TestCase):
    def test_personal_address_is_flagged(self):
        self.assertEqual(kinds("contact someone@gmail.com"),
                         [("email", "someone@gmail.com")])

    def test_placeholder_domains_pass(self):
        text = ("user@example.com pass@sub.example.com "
                "x@users.noreply.github.com announce@freebsd.org")
        self.assertEqual(kinds(text), [])


class SecretTests(unittest.TestCase):
    def test_private_key_and_tokens_are_flagged(self):
        text = "\n".join([
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "token ghp_" + "a" * 36,
            "aws AKIA" + "B" * 16,
            "hook https://discord.com/api/webhooks/123456/abc-DEF_9",
        ])
        self.assertEqual([f.line for f in scrub_check.scan_text(text)], [1, 2, 3, 4])
        self.assertTrue(all(k == "secret" for k, _ in kinds(text)))

    def test_public_key_passes(self):
        self.assertEqual(kinds("-----BEGIN PUBLIC KEY-----"), [])


class SuppressionTests(unittest.TestCase):
    def test_marker_suppresses_only_its_line(self):
        text = "a 192.168.1.42  -- scrub:ok\nb 192.168.1.43\n"
        self.assertEqual([(f.line, f.value) for f in scrub_check.scan_text(text)],
                         [(2, "192.168.1.43")])

    def test_path_allowance_is_per_kind(self):
        text = "1.9.9.9 someone@gmail.com"
        self.assertEqual(kinds(text, "tools/test_vps_setup.py"),
                         [("email", "someone@gmail.com")])

    def test_windows_separators_match_path_allowance(self):
        self.assertEqual(kinds("6.6.6.6", "tools\\test_vps_setup.py"), [])


class FileTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_binary_files_are_skipped(self):
        path = self.root / "dump.bin"
        path.write_bytes(b"\0\1\2 192.168.1.42")
        self.assertEqual(scrub_check.scan_file(path), [])

    def test_directory_scan_reports_relative_paths(self):
        (self.root / "sub").mkdir()
        (self.root / "sub" / "cap.txt").write_text("ok\nleak 192.168.1.42\n",
                                                   encoding="utf-8")
        findings = scrub_check.scan_paths(["sub"], root=self.root)
        self.assertEqual([f.render() for f in findings],
                         ["sub/cap.txt:2: ipv4: 192.168.1.42"])

    def test_main_exit_codes(self):
        clean = self.root / "clean.txt"
        clean.write_text("203.0.113.21\n", encoding="utf-8")
        dirty = self.root / "dirty.txt"
        dirty.write_text("192.168.1.42\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(scrub_check.main([str(clean)]), 0)
            self.assertEqual(scrub_check.main([str(dirty)]), 1)


class CommittedTreeTests(unittest.TestCase):
    def test_tracked_files_are_scrubbed(self):
        try:
            paths = scrub_check._git_paths(scrub_check.ROOT, staged=False)
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("not a git checkout")
        findings = scrub_check.scan_paths(paths)
        self.assertEqual([f.render() for f in findings], [])


if __name__ == "__main__":
    unittest.main()
