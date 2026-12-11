#!/usr/bin/env python3
"""Shell-side guards: the operation lock outlives neither its process nor a
reboot, and a recycled process id does not inherit it."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CLI = (ROOT / "src" / "proxy-unifi").read_text(encoding="utf-8")
INSTALLER = (ROOT / "install.sh").read_text(encoding="utf-8")
SHELLS = [shell for shell in ("dash", "bash") if shutil.which(shell)]


def function(source, name):
    start = re.search(r"^" + re.escape(name) + r"\(\)\s*\{[^\n]*", source, re.M)
    if start is None:
        raise AssertionError("missing production helper: " + name)
    if re.search(r"\}\s*(?:#.*)?$", start.group()):
        return start.group()
    end = re.search(r"^\}", source[start.end():], re.M)
    return source[start.start():start.end() + end.end()]


def fake_stat(pid, start):
    # comm may hold spaces and parentheses; field 22 is the start time.
    fields = ["S"] + ["0"] * 18 + [str(start)] + ["0"] * 30
    return "%d (odd) name) %s\n" % (pid, " ".join(fields))


class LockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="proxy-lock-")
        self.work = Path(self.tmp.name)
        self.holder = subprocess.Popen(["sleep", "60"])
        self.addCleanup(self.holder.kill)
        self.addCleanup(self.tmp.cleanup)
        self.lock = self.work / "root" / ".lock"
        self.lock.mkdir(parents=True)
        (self.lock / "pid").write_text("%d\n" % self.holder.pid)
        proc = self.work / "proc" / str(self.holder.pid)
        proc.mkdir(parents=True)
        (proc / "stat").write_text(fake_stat(self.holder.pid, 4242))

    def run_sh(self, shell, source, names, command):
        script = self.work / "case.sh"
        script.write_text("ROOT=%s\nLOCK_DIR=%s\nPROC_DIR=%s\nLOCK_HELD=0\n"
                          "err() { printf '%%s\\n' \"$*\" >&2; }\nfatal() { err \"$*\"; exit 1; }\n"
                          % (self.work / "root", self.lock, self.work / "proc")
                          + "\n".join(function(source, name) for name in names) + "\n" + command + "\n")
        return subprocess.run([shell, str(script)], text=True, timeout=20,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    cli = ["proc_start", "lock_owner_alive", "acquire_lock", "release_lock", "lock_busy"]

    def test_live_owner_keeps_the_lock(self):
        (self.lock / "start").write_text("4242\n")
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.assertEqual(self.run_sh(shell, CLI, self.cli, "lock_busy").returncode, 0)

    def test_owner_from_before_a_reboot_or_a_recycled_pid_is_stale(self):
        (self.lock / "start").write_text("99\n")
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.assertEqual(self.run_sh(shell, CLI, self.cli, "lock_busy").returncode, 1)
                result = self.run_sh(shell, CLI, self.cli, "acquire_lock && cat \"$LOCK_DIR/pid\"")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotEqual(result.stdout.strip(), str(self.holder.pid))
                self.lock.joinpath("pid").write_text("%d\n" % self.holder.pid)
                self.lock.joinpath("start").write_text("99\n")

    def test_lock_without_a_start_time_still_counts_its_live_owner(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.assertEqual(self.run_sh(shell, CLI, self.cli, "lock_busy").returncode, 0)

    def test_installer_breaks_a_recycled_lock_too(self):
        (self.lock / "start").write_text("99\n")
        names = ["install_proc_start", "install_lock_owner_alive", "acquire_install_lock"]
        for shell in SHELLS:
            with self.subTest(shell=shell):
                result = self.run_sh(shell, INSTALLER, names, "acquire_install_lock && cat \"$LOCK_DIR/pid\"")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotEqual(result.stdout.strip(), str(self.holder.pid))
                self.lock.joinpath("pid").write_text("%d\n" % self.holder.pid)
                self.lock.joinpath("start").write_text("99\n")


if __name__ == "__main__":
    unittest.main()
