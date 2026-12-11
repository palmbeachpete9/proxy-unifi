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


SHA = "a" * 40
CURL_STUB = r'''
bounded_curl() {
    case "$1" in
        https://api.github.com/repos/o/r/git/trees/*) _f="$WEB/tree.json" ;;
        https://cdn.jsdelivr.net/gh/o/r@*) _f="$WEB/cdn/${1#*@*/}" ;;
        https://raw.githubusercontent.com/o/r/*) _f="$WEB/raw/${1#https://raw.githubusercontent.com/o/r/*/}" ;;
        *) return 1 ;;
    esac
    _f="${_f%%\?*}"
    echo "$1" >> "$WEB/log"
    [ -f "$_f" ] && cp "$_f" "$2"
}
'''


class InstallerSourceTests(unittest.TestCase):
    """Files fetched one by one (the source archive unreachable) must match
    GitHub's record of the pinned commit: a CDN copy that differs is not used."""

    def setUp(self):
        import hashlib, json
        self.tmp = tempfile.TemporaryDirectory(prefix="proxy-install-")
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.web = self.work / "web"
        good = b"#!/bin/sh\necho good\n"
        self.good = good
        for side in ("cdn", "raw"):
            (self.web / side / "src").mkdir(parents=True)
            (self.web / side / "src" / "proxy-unifi").write_bytes(good)
        blob = hashlib.sha1(b"blob %d\0" % len(good) + good).hexdigest()
        tree = {"sha": SHA, "truncated": False,
                "tree": [{"path": "src/proxy-unifi", "type": "blob", "sha": blob}]}
        (self.web / "tree.json").write_text(json.dumps(tree))
        (self.work / "wd").mkdir()

    def run_fetch(self, shell):
        names = ["pin_sources", "verify_blob", "fetch_remote", "fetch"]
        script = self.work / "case.sh"
        script.write_text("set -eu\nPROJECT_REPO=o/r\nPYTHON=python3\nWORKDIR=%s\nWEB=%s\n"
                          "REPO_RAW=unused\nSCRIPT_DIR=''\nSOURCE_DIR=''\nCACHEBUST=1\n"
                          % (self.work / "wd", self.web) + CURL_STUB
                          + "\n".join(function(INSTALLER, n) for n in names)
                          + '\npin_sources %s\nfetch proxy-unifi "$WORKDIR/out" 0755\n' % SHA)
        result = subprocess.run([shell, str(script)], text=True, timeout=30,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out = self.work / "wd" / "out"
        return result, (out.read_bytes() if out.exists() else None)

    def reset(self):
        for path in (self.work / "wd").iterdir():
            path.unlink()
        (self.web / "log").unlink(missing_ok=True)

    def test_tampered_cdn_copy_falls_back_to_github(self):
        (self.web / "cdn" / "src" / "proxy-unifi").write_bytes(b"#!/bin/sh\necho evil\n")
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                result, data = self.run_fetch(shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(data, self.good)

    def test_matching_cdn_copy_is_used(self):
        (self.web / "raw" / "src" / "proxy-unifi").unlink()
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                result, data = self.run_fetch(shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(data, self.good)

    def test_without_githubs_record_the_cdn_is_not_used(self):
        (self.web / "tree.json").unlink()
        (self.web / "cdn" / "src" / "proxy-unifi").write_bytes(b"#!/bin/sh\necho evil\n")
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                result, data = self.run_fetch(shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(data, self.good)
                self.assertNotIn("jsdelivr", (self.web / "log").read_text())

    def test_a_tampered_github_copy_is_refused_too(self):
        for side in ("cdn", "raw"):
            (self.web / side / "src" / "proxy-unifi").write_bytes(b"#!/bin/sh\necho evil\n")
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset()
                result, data = self.run_fetch(shell)
                self.assertNotEqual(result.returncode, 0)
                self.assertIsNone(data)


class InstallerRollbackTests(unittest.TestCase):
    def test_systemd_reloads_after_the_old_units_are_back(self):
        with tempfile.TemporaryDirectory(prefix="proxy-rollback-") as tmp:
            work = Path(tmp)
            backup, units = work / "backup", work / "units"
            backup.mkdir()
            units.mkdir()
            (backup / "snapshotted").write_text("")
            (backup / "a.service.present").write_text("")
            (backup / "a.service").write_text("old\n")
            (units / "a.service").write_text("new\n")
            marker = work / "marker"
            marker.write_text("")
            body = function(INSTALLER, "restore_service_state").replace("/etc/systemd/system", str(units))
            for shell in SHELLS:
                with self.subTest(shell=shell):
                    (units / "a.service").write_text("new\n")
                    log = work / "log"
                    log.write_text("")
                    script = work / "case.sh"
                    script.write_text(
                        "UNITS=a.service\nSERVICE_STATE_MARKER=%s\nSERVICE_STATE_BACKUP=%s\n"
                        "systemctl() { echo \"$* $(cat %s/a.service)\" >> %s; }\n%s\n"
                        "restore_service_state\n" % (marker, backup, units, log, body))
                    result = subprocess.run([shell, str(script)], text=True, timeout=20,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    calls = log.read_text().splitlines()
                    reloads = [c for c in calls if c.startswith("daemon-reload")]
                    self.assertEqual(reloads, ["daemon-reload old"], calls)


class UnitTests(unittest.TestCase):
    def test_every_oneshot_unit_has_a_start_timeout(self):
        # A oneshot unit waits forever by default, and its timer never fires again.
        services = re.findall(r"^\[Service\]\n(.*?)^EOF$", CLI, re.M | re.S)
        oneshots = [body for body in services if "Type=oneshot" in body]
        self.assertGreaterEqual(len(oneshots), 4)
        for body in oneshots:
            self.assertRegex(body, r"(?m)^TimeoutStartSec=\d+min$", body)


class CorePinTests(unittest.TestCase):
    def test_sing_box_archives_are_checked_against_pinned_digests(self):
        install = function(CLI, "cmd_install_singbox")
        self.assertNotIn("github_asset_digest", install)
        self.assertIn("singbox_sha256", install)
        tag = re.search(r'^SINGBOX_TAG="(v[0-9.]+)"', CLI, re.M).group(1)
        self.assertIn(tag, function(CLI, "singbox_sha256"))
        for shell in SHELLS:
            for arch in ("amd64", "arm64", "armv7"):
                with self.subTest(shell=shell, arch=arch):
                    out = subprocess.run([shell, "-c", 'SINGBOX_TAG=%s\n%s\nsingbox_sha256 %s'
                                          % (tag, function(CLI, "singbox_sha256"), arch)],
                                         text=True, stdout=subprocess.PIPE, timeout=10)
                    self.assertRegex(out.stdout.strip(), r"^[0-9a-f]{64}$")
            out = subprocess.run([shell, "-c", 'SINGBOX_TAG=v0.0.1\n%s\nsingbox_sha256 arm64'
                                  % function(CLI, "singbox_sha256")], timeout=10)
            self.assertNotEqual(out.returncode, 0, "a new tag needs new digests")


class RebuildTests(unittest.TestCase):
    def test_a_refused_rebuild_leaves_no_candidate_config(self):
        # The candidate holds the WireGuard private key; boot recovery runs
        # this outside a transaction, so nothing else would remove it.
        with tempfile.TemporaryDirectory(prefix="proxy-rebuild-") as tmp:
            etc = Path(tmp) / "etc"
            etc.mkdir()
            (etc / "link.txt").write_text("vless://x\n")
            (etc / "config.json").write_text("{}\n")
            script = ("ETC_DIR=%s OUTBOUND_LINK=%s/link.txt CONFIG=%s/config.json RUN_DIR=%s\n"
                      "current_engine() { echo xray; }\nensure_run_dir() { :; }\nc_ylw() { :; }\n"
                      "err() { echo \"error: $*\" >&2; }\nfatal() { err \"$*\"; exit 1; }\n"
                      "_build_config_file() { tmpcfg=\"$(mktemp \"$ETC_DIR/.cfg.XXXXXX\")\"; "
                      "echo secret > \"$tmpcfg\"; fatal 'refused'; }\n"
                      % (etc, etc, etc, tmp) + function(CLI, "rebuild_active_config")
                      + "\nrebuild_active_config\n")
            for shell in SHELLS:
                with self.subTest(shell=shell):
                    result = subprocess.run([shell, "-c", script], text=True, timeout=10,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(sorted(p.name for p in etc.iterdir()), ["config.json", "link.txt"])


class UninstallTests(unittest.TestCase):
    def test_the_guard_timer_and_a_running_guard_stop_before_the_guard_is_removed(self):
        # A guard run already under way could put the guard back after
        # fw_unlock, with no timer left to clear it.
        stubs = ("need_root() { :; }\ndisable_refresh_timer() { :; }\nsleep() { :; }\n"
                 "systemctl() { echo \"systemctl $*\" >> \"$LOG\"; case \"$1\" in is-active) return 3 ;; esac; }\n"
                 "ingress_down() { :; }\nfw_unlock() { echo fw_unlock >> \"$LOG\"; }\nrm() { :; }\n"
                 "remove_proxy_link() { :; }\nc_ylw() { :; }\nfatal() { exit 1; }\n"
                 "SERVICE_NAME=proxy-unifi GUARD_SERVICE_NAME=proxy-unifi-guard FB_SERVICE_NAME=fb\n")
        script = stubs + function(CLI, "disable_guard_timer") + "\n" + function(CLI, "cmd_uninstall") + "\ncmd_uninstall\n"
        for shell in SHELLS:
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp) / "calls"
                subprocess.run([shell, "-c", script], timeout=10, env=dict(os.environ, LOG=str(log)))
                calls = log.read_text().splitlines()
                unlock = calls.index("fw_unlock")
                self.assertIn("systemctl disable --now proxy-unifi-guard.timer", calls[:unlock])
                self.assertIn("systemctl stop proxy-unifi-guard.service", calls[:unlock])


class HealthReasonTests(unittest.TestCase):
    def test_reason_lists_only_the_wireguard_port(self):
        script = ("WG_PORT=5182 SERVICE_NAME=proxy-unifi\n"
                  "systemctl() { echo ActiveState=active; }\ningress_active() { return 1; }\n"
                  "ss() { echo 'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process'\n"
                  "       echo 'UNCONN 0 0 0.0.0.0:51821 0.0.0.0:* users:((\"other\",pid=7,fd=3))'\n"
                  "       echo 'UNCONN 0 0 127.0.0.1:5182 0.0.0.0:* users:((\"xray\",pid=8,fd=3))'; }\n"
                  + function(CLI, "health_why") + "\nhealth_why\n")
        for shell in SHELLS:
            with self.subTest(shell=shell):
                out = subprocess.run([shell, "-c", script], text=True, timeout=20,
                                     stdout=subprocess.PIPE).stdout
                self.assertIn("xray", out)
                self.assertNotIn("other", out)


class RouteDiagnosticTests(unittest.TestCase):
    """The LAN-route diagnostic reads the routes itself: the CLI has no
    status or set command (everything is in its menu)."""

    def test_finds_the_lan_route_table_without_the_cli(self):
        with tempfile.TemporaryDirectory(prefix="proxy-diag-") as tmp:
            bin_dir = Path(tmp)
            stubs = {
                "ip": "case \"$*\" in\n"
                      "  'route show table all') echo 'default via 169.254.78.2 dev pu-lr0 table 201 metric 1'\n"
                      "      echo 'default dev wgclt1 table 201 proto static' ;;\n"
                      "  'route show table 201') echo 'default via 169.254.78.2 dev pu-lr0 metric 1' ;;\n"
                      "  *) : ;;\nesac\n",
                "proxy": "echo called >> \"%s/proxy-called\"; exit 1\n" % tmp,
                "curl": "echo '200 1250000'\n",
                "python3": "echo 10\n",
                "uname": "echo 5.4.213\n",
            }
            for name, body in stubs.items():
                path = bin_dir / name
                path.write_text("#!/bin/sh\n" + body)
                path.chmod(0o755)
            env = dict(os.environ, PATH="%s:/usr/bin:/bin" % bin_dir)
            for shell in SHELLS:
                with self.subTest(shell=shell):
                    result = subprocess.run([shell, str(ROOT / "tools" / "lan-route-diag.sh")],
                                            env=env, text=True, timeout=30,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("lan route: on via table 201", result.stdout)
                    self.assertFalse((bin_dir / "proxy-called").exists())

    def test_without_lan_route_it_names_the_menu_item(self):
        with tempfile.TemporaryDirectory(prefix="proxy-diag-") as tmp:
            stub = Path(tmp) / "ip"
            stub.write_text("#!/bin/sh\n:\n")
            stub.chmod(0o755)
            env = dict(os.environ, PATH="%s:/usr/bin:/bin" % tmp)
            for shell in SHELLS:
                with self.subTest(shell=shell):
                    result = subprocess.run([shell, str(ROOT / "tools" / "lan-route-diag.sh")],
                                            env=env, text=True, timeout=30,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("LAN route", result.stdout)
                    self.assertNotIn("proxy set", result.stdout)


if __name__ == "__main__":
    unittest.main()
