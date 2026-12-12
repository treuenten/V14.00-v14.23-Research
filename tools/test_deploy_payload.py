#!/usr/bin/env python3
"""Tests for exploit/host/deploy_payload.py (the cross-platform payload deployer).

They pin the deployer's offline contract so the Windows-only version cannot creep
back and so the Mac/Linux host-setup flow stays one command: source resolution
(phase_d / rage shortcuts + arbitrary paths), webroot resolution (explicit
--target, --webroot, and auto-detect / ambiguous / none), the node --check gate,
timestamped backup of the replaced file, byte-identical copy, and dry-run writing
nothing. No network, no console, no host launch. Offline.
"""

import importlib.util
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEPLOY_PY = ROOT / "exploit" / "host" / "deploy_payload.py"
PHASE_D_SRC = ROOT / "exploit" / "poc" / "payload_phase_d_min.js"
SERVED_REL = Path("document") / "en" / "ps5" / "src" / "poc" / "payload.js"


def _load():
    spec = importlib.util.spec_from_file_location("deploy_payload_mod", DEPLOY_PY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


dp = _load()


class _Args:
    """Stand-in for the argparse namespace resolve_* consume."""
    def __init__(self, **kw):
        self.source = kw.get("source")
        self.src = kw.get("src")
        self.phase_d = kw.get("phase_d", False)
        self.rage = kw.get("rage", False)
        self.webroot = kw.get("webroot")
        self.target = kw.get("target")


class SourceResolution(unittest.TestCase):
    def test_phase_d_shortcut_resolves_to_committed_payload(self):
        src = dp.resolve_source(_Args(phase_d=True))
        self.assertEqual(src, PHASE_D_SRC.resolve())

    def test_rage_shortcut_resolves_to_committed_payload(self):
        src = dp.resolve_source(_Args(rage=True))
        self.assertEqual(src, (ROOT / "exploit" / "poc" / "payload.js").resolve())

    def test_positional_keyword_resolves(self):
        src = dp.resolve_source(_Args(source="phase-d"))
        self.assertEqual(src, PHASE_D_SRC.resolve())

    def test_explicit_path_source(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.js"
            p.write_text("//\n", encoding="utf-8")
            self.assertEqual(dp.resolve_source(_Args(src=str(p))), p.resolve())

    def test_missing_source_raises(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                dp.resolve_source(_Args(src=str(Path(d) / "nope.js")))


class TargetResolution(unittest.TestCase):
    def test_explicit_target(self):
        with tempfile.TemporaryDirectory() as d:
            t = Path(d) / "a" / "payload.js"
            got, auto = dp.resolve_target(_Args(target=str(t)))
            self.assertEqual(got, t.resolve())
            self.assertFalse(auto)

    def test_webroot_builds_served_path(self):
        with tempfile.TemporaryDirectory() as d:
            got, auto = dp.resolve_target(_Args(webroot=d))
            self.assertEqual(got, (Path(d).resolve() / SERVED_REL))
            self.assertFalse(auto)

    def test_autodetect_single_webroot(self):
        with tempfile.TemporaryDirectory() as d:
            poc = Path(d) / SERVED_REL.parent
            poc.mkdir(parents=True)
            # resolve_target auto-detect probes cwd; emulate by passing webroot None
            # and chdir into the tree.
            import os
            old = os.getcwd()
            try:
                os.chdir(poc)
                got, auto = dp.resolve_target(_Args())
                self.assertTrue(auto)
                self.assertEqual(got, (poc / "payload.js").resolve())
            finally:
                os.chdir(old)

    def test_autodetect_none_raises(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            old = os.getcwd()
            try:
                os.chdir(d)
                with self.assertRaises(ValueError):
                    dp.resolve_target(_Args())
            finally:
                os.chdir(old)


class SyntaxCheck(unittest.TestCase):
    def test_skip_when_disabled(self):
        ran, ok, _ = dp.syntax_check(PHASE_D_SRC, enabled=False)
        self.assertFalse(ran)
        self.assertTrue(ok)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_good_payload_passes(self):
        ran, ok, _ = dp.syntax_check(PHASE_D_SRC, enabled=True)
        self.assertTrue(ran and ok)

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_broken_payload_fails(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "bad.js"
            bad.write_text("function (", encoding="utf-8")
            ran, ok, _ = dp.syntax_check(bad, enabled=True)
            self.assertTrue(ran)
            self.assertFalse(ok)


class DeployBehaviour(unittest.TestCase):
    def _webroot(self, d):
        poc = Path(d) / SERVED_REL.parent
        poc.mkdir(parents=True)
        target = poc / "payload.js"
        target.write_text("// old payload\n", encoding="utf-8")
        return target

    def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            target = self._webroot(d)
            before = target.read_text(encoding="utf-8")
            rc = dp.deploy(PHASE_D_SRC, target, do_check=False, dry_run=True)
            self.assertEqual(rc, 0)
            self.assertEqual(target.read_text(encoding="utf-8"), before)

    def test_real_deploy_is_byte_identical_and_backs_up(self):
        with tempfile.TemporaryDirectory() as d:
            target = self._webroot(d)
            rc = dp.deploy(PHASE_D_SRC, target, do_check=False, dry_run=False)
            self.assertEqual(rc, 0)
            self.assertEqual(target.read_bytes(), PHASE_D_SRC.read_bytes())
            backups = list(target.parent.glob("payload.js.bak.*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), "// old payload\n")

    def test_first_deploy_creates_target_dir_no_backup(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / SERVED_REL        # parent does not exist yet
            rc = dp.deploy(PHASE_D_SRC, target, do_check=False, dry_run=False)
            self.assertEqual(rc, 0)
            self.assertTrue(target.is_file())
            self.assertEqual(list(target.parent.glob("payload.js.bak.*")), [])

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_broken_source_aborts_with_code_2(self):
        with tempfile.TemporaryDirectory() as d:
            target = self._webroot(d)
            bad = Path(d) / "bad.js"
            bad.write_text("function (", encoding="utf-8")
            rc = dp.deploy(bad, target, do_check=True, dry_run=False)
            self.assertEqual(rc, 2)
            # target untouched
            self.assertEqual(target.read_text(encoding="utf-8"), "// old payload\n")


class MainEntry(unittest.TestCase):
    def test_main_phase_d_into_webroot(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / SERVED_REL.parent).mkdir(parents=True)
            rc = dp.main(["--phase-d", "--webroot", d, "--no-check"])
            self.assertEqual(rc, 0)
            self.assertEqual((Path(d) / SERVED_REL).read_bytes(), PHASE_D_SRC.read_bytes())

    def test_main_no_args_is_usage_error(self):
        self.assertEqual(dp.main([]), 1)


if __name__ == "__main__":
    unittest.main()
