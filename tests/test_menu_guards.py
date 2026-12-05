#!/usr/bin/env python3
"""Menu answers apply to what the menu showed, and menu scratch never outlives
an action: a refresh between list and answer, another session's change, a
hang-up in the editor, a crash."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import mksub

SOURCE = (ROOT / "src" / "proxy-unifi").read_text()
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
SHELLS = list(dict.fromkeys(filter(None, (shutil.which("sh"), shutil.which("dash")))))


def function(name):
    lines = SOURCE.splitlines(keepends=True)
    start = next(i for i, line in enumerate(lines) if line.startswith(name + "() {"))
    if lines[start].rstrip().endswith("}"):
        return lines[start]
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("}"))
    return "".join(lines[start:end + 1])


FUNCTIONS = "".join(function(name) for name in (
    "have", "_uint", "_in_range", "sha256_of", "atomic_write", "ensure_run_dir", "on_exit", "cleanup_traps",
    "scratch_sweep", "sub_fp", "pool_fp", "menu_still_shown", "sub_valid_id", "sub_list",
    "sub_show", "sub_shown_node", "sub_select", "awg_secure_dirs", "awg_edit_until_valid",
    "menu_awg_create",
))

PRELUDE = r'''
set -u
ROOT="$WORK/root"; ETC_DIR="$ROOT/etc"; SUB_DIR="$ETC_DIR/subscription"
SUB_SELECTED="$SUB_DIR/selected"; SUB_SELECTED_META="$SUB_DIR/selected.json"
FB_POOL="$ETC_DIR/fallback.json"; AWG_DIR="$ETC_DIR/awg"
AWG_PROFILES_DIR="$AWG_DIR/profiles"; AWG_DRAFT_DIR="$ROOT/.awg-drafts"
MKSUB="$SRC/mksub.py"; MKAWG="$SRC/mkawg.py"; TAB="$(printf '\t')"
RUN_DIR=""; TXN_DIR=""; BG_PID=""; EDIT_DRAFT=""; UPDATE_BACKUP=""; GEO_BACKUP=""
SHOWN_SUB=""; SHOWN_POOL=""
py() { python3 "$@"; }
fatal() { echo "FATAL: $*" >&2; exit 9; }
c_grn() { :; }; c_ylw() { echo "$*"; }; c_red() { echo "$*"; }; err() { :; }
release_lock() { :; }; txn_rollback() { :; }
txn_begin() { :; }; txn_commit() { :; }; fallback_detach() { :; }
sub_selected_sub() { :; }; sub_meta_add_sub() { :; }
cmd_import() { printf '%s\n' "$1" > "$WORK/imported"; }
cmd_import_json() { echo pool > "$WORK/imported"; }
mkdir -p "$SUB_DIR/1" "$ROOT"
'''


def catalog(hosts):
    feed = "\n".join("vless://%s@%s:443?security=tls#%s" % (UUID, host, host) for host in hosts)
    return json.dumps(mksub.process_body(feed.encode()))


class Fixture:
    def __init__(self, test):
        self.test = test
        self.work = Path(tempfile.mkdtemp())
        test.addCleanup(shutil.rmtree, self.work, True)
        (self.work / "root" / "etc" / "subscription" / "1").mkdir(parents=True)
        self.sub = self.work / "root" / "etc" / "subscription" / "1"
        (self.sub / "url.txt").write_text("https://provider.example/sub\n")

    def run(self, shell, body, stdin=""):
        script = self.work / "case.sh"
        script.write_text(PRELUDE + FUNCTIONS + body)
        env = dict(os.environ, WORK=str(self.work), SRC=str(ROOT / "src"))
        return subprocess.run([shell, str(script)], env=env, input=stdin, text=True,
                              capture_output=True, timeout=60)


class NodeChoice(unittest.TestCase):
    def test_refresh_between_list_and_answer_selects_the_node_shown(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self)
                (f.sub / "catalog.json").write_text(catalog(["a.example.com", "b.example.com"]))
                # #2 on screen is b; after the refresh #2 is a.
                refreshed = catalog(["c.example.com", "a.example.com", "b.example.com"])
                (f.work / "refreshed.json").write_text(refreshed)
                done = f.run(shell, r'''
sub_show 1 >/dev/null
cp "$WORK/refreshed.json" "$SUB_DIR/1/catalog.json"
sub_shown_node 1 2
sub_select 1 2 "$_node"
''')
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn("@b.example.com:", (f.work / "imported").read_text())

    def test_node_gone_after_refresh_changes_nothing(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self)
                (f.sub / "catalog.json").write_text(catalog(["a.example.com", "b.example.com"]))
                (f.work / "refreshed.json").write_text(catalog(["a.example.com", "c.example.com"]))
                done = f.run(shell, r'''
sub_show 1 >/dev/null
cp "$WORK/refreshed.json" "$SUB_DIR/1/catalog.json"
sub_shown_node 1 2
sub_select 1 2 "$_node"
''')
                self.assertEqual(done.returncode, 9)
                self.assertIn("left subscription 1", done.stderr)
                self.assertFalse((f.work / "imported").exists())

    def test_number_not_in_the_list_shown_is_refused(self):
        f = Fixture(self)
        (f.sub / "catalog.json").write_text(catalog(["a.example.com"]))
        done = f.run(SHELLS[0], 'sub_show 1 >/dev/null\nsub_shown_node 1 2 || echo refused\n')
        self.assertIn("refused", done.stdout)

    def test_pool_add_uses_the_node_shown(self):
        work = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, work, True)
        shown = json.loads(catalog(["a.example.com", "b.example.com"]))
        node_b = next(n for n in shown["nodes"] if n["n"] == 2)["id"]
        (work / "live.json").write_text(catalog(["b.example.com", "a.example.com"]))
        add = [sys.executable, str(ROOT / "src" / "mkfallback.py"), "add", "--pool",
               str(work / "pool.json"), "--sub", "1", "--catalog", str(work / "live.json")]
        done = subprocess.run(add + ["--id", node_b], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        pool = json.loads((work / "pool.json").read_text())
        self.assertEqual([entry["meta"]["id"] for entry in pool["nodes"]], [node_b])
        gone = subprocess.run(add + ["--id", "f" * 64], capture_output=True, text=True)
        self.assertNotEqual(gone.returncode, 0)
        self.assertIn("left the subscription", gone.stderr)


class ShownStateGuard(unittest.TestCase):
    def check(self, change):
        f = Fixture(self)
        (f.work / "root" / "etc" / "fallback.json").write_text('{"nodes": []}\n')
        return f.run(SHELLS[0], r'''
SHOWN_SUB="$(sub_fp 1)"; SHOWN_POOL="$(pool_fp)"
''' + change + '\nmenu_still_shown && echo applied\n')

    def test_unchanged_state_applies(self):
        self.assertIn("applied", self.check(":").stdout)

    def test_replaced_subscription_is_refused(self):
        done = self.check('echo https://other.example/sub > "$SUB_DIR/1/url.txt"')
        self.assertEqual(done.returncode, 9)
        self.assertIn("subscription 1 changed", done.stderr)

    def test_removed_subscription_is_refused(self):
        done = self.check('rm -rf "$SUB_DIR/1"')
        self.assertEqual(done.returncode, 9)

    def test_changed_pool_is_refused(self):
        done = self.check('echo \'{"nodes": [1]}\' > "$FB_POOL"')
        self.assertEqual(done.returncode, 9)
        self.assertIn("fallback pool changed", done.stderr)

    def test_no_menu_no_check(self):
        f = Fixture(self)
        done = f.run(SHELLS[0], 'rm -rf "$SUB_DIR/1"\nmenu_still_shown && echo applied\n')
        self.assertIn("applied", done.stdout)


class Scratch(unittest.TestCase):
    EDITOR = r'''
awg_editor() { AWG_EDITOR="$WORK/editor"; AWG_SAVE=x; }
printf '#!/bin/sh\necho "PrivateKey = secret" > "$1"\nkill -HUP $PPID\nsleep 2\n' > "$WORK/editor"
chmod +x "$WORK/editor"
'''

    def test_hangup_in_the_editor_removes_the_draft(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self)
                done = f.run(shell, self.EDITOR + '( cleanup_traps; menu_awg_create ); echo "rc=$?"\n',
                             stdin="Home\n")
                self.assertIn("rc=129", done.stdout, done.stdout + done.stderr)
                drafts = f.work / "root" / ".awg-drafts"
                self.assertTrue(drafts.is_dir())
                self.assertEqual(list(drafts.iterdir()), [])

    def test_every_menu_action_installs_the_cleanup(self):
        menu = function("cmd_menu")
        actions = menu[menu.index('case "$sel" in'):menu.index("Invalid selection")]
        self.assertEqual(actions.count("( "), actions.count("( cleanup_traps; "))
        self.assertGreaterEqual(actions.count("( cleanup_traps; "), 20)

    def test_sweep_removes_only_stale_scratch(self):
        f = Fixture(self)
        root = f.work / "root"
        old, new = root / ".run.old", root / ".run.new"
        drafts = root / ".awg-drafts"
        for path in (old, new, drafts):
            path.mkdir(parents=True)
        (drafts / "old.conf").write_text("x")
        (drafts / "new.conf").write_text("x")
        stale = time.time() - 13 * 3600
        for path in (old, drafts / "old.conf"):
            os.utime(path, (stale, stale))
        done = f.run(SHELLS[0], "scratch_sweep\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(old.exists())
        self.assertTrue(new.exists())
        self.assertEqual([p.name for p in drafts.iterdir()], ["new.conf"])


if __name__ == "__main__":
    unittest.main()
