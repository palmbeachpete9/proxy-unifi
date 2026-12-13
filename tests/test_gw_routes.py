#!/usr/bin/env python3
"""UniFi OS & Applications updates: /etc/hosts pins and per-user routing rules."""

import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "src" / "proxy-unifi").read_text(encoding="utf-8")
SHELLS = list(dict.fromkeys(filter(None, (shutil.which("sh"), shutil.which("dash")))))
DEFAULT_DOMAINS = "fw-update.ui.com,fw-update.ubnt.com,fw-download.ui.com,fw-download.ubnt.com,apt.artifacts.ui.com,apt-beta.artifacts.ui.com,apt-release-candidate.artifacts.ui.com,jfrog-prod-usw2-shared-oregon-main.s3.amazonaws.com,static.ui.com,static.ubnt.com"
OLD_DEFAULT_DOMAINS = "fw-update.ui.com,fw-update.ubnt.com,fw-download.ui.com,fw-download.ubnt.com,apt.artifacts.ui.com,apt-beta.artifacts.ui.com,apt-release-candidate.artifacts.ui.com,jfrog-prod-usw2-shared-oregon-main.s3.amazonaws.com"
TAG = "# proxy-unifi: UniFi updates"
HOSTS = "127.0.0.1\tlocalhost\n# a comment of the user's\n192.0.2.9 old.example.org\n"
RULES = [["pref", "21", "nop"], ["pref", "19", "uidrange", "990-990", "goto", "21"],
         ["pref", "20", "iif", "lo", "lookup", "7708"]]
ANSWERS = "52.41.165.175 updates.example.com\n35.166.218.47 updates.example.com\n52.1.2.3 packages.example.com\n"
ON = 'GW_ROUTES="on"\nGW_ROUTES_DOMAINS="updates.example.com,packages.example.com"\nINNER_DNS="2001:db8::1,1.1.1.1"\n'
FOREIGN_RULE = ["pref", "20", "fwmark", "0x1", "lookup", "99"]


def function(name):
    start = re.search(r"^" + re.escape(name) + r"\(\)\s*\{[^\n]*", SOURCE, re.M)
    if re.search(r"\}\s*(?:#.*)?$", start.group()):
        return start.group()
    end = re.search(r"^\}", SOURCE[start.end():], re.M)
    return SOURCE[start.start():start.end() + end.end()]


FUNCTIONS = "\n".join(function(name) for name in (
    "settings_defaults", "_uint", "_in_range", "_gw_domains", "load_settings",
    "save_settings", "atomic_write", "fsync_dir", "fsync_tree", "txn_begin", "txn_commit",
    "txn_rollback", "restore_transaction_files", "restore_runtime_state", "recover_transaction",
    "_unit_state", "ingress_active", "unifi_client_if", "cmd_set",
    "_gw_error", "_gw_pins", "_gw_hosts_write", "_gw_resolve", "_gw_rule", "_gw_teardown",
    "gw_routes_down", "_gw_inner_dns", "gw_routes_reconcile", "_gw_reconcile", "gw_routes_status",
))

MOCK = r'''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

path = Path(os.environ["WORK"]) / "state.json"
state = json.loads(path.read_text())
tool, args = Path(sys.argv[0]).name, sys.argv[1:]
state["calls"].append([tool, *args])
code = 0


def bare(address):
    return address[:-3] if address.endswith("/32") else address


if tool == "ip":
    if args[:3] == ["-o", "link", "show"]:
        if state["wg_up"]:
            print("4: wgclt1: <POINTOPOINT,UP>")
    elif args == ["rule", "show"]:
        for rule in state["rules"]:
            print(f"{rule[1]}:\tfrom all {' '.join(rule[2:])}")
    elif args[:2] == ["rule", "add"]:
        if state["fail_rule"]:
            code = 2
        else:
            state["rules"].append(args[2:])
    elif args[:2] == ["rule", "del"]:
        match = [r for r in state["rules"] if r[1] == args[3] and all(t in r for t in args[4:])]
        if match:
            state["rules"].remove(match[0])
        else:
            code = 2
    elif args == ["-4", "route", "show", "table", "7708"]:
        if state["routes"]:
            print("\n".join(state["routes"]))
    elif args == ["route", "flush", "table", "7708"]:
        state["routes"].clear()
    elif args[:2] == ["route", "replace"] and args[-2:] == ["table", "7708"]:
        if state["fail_route"]:
            state["fail_route"] = False
            code = 2
        elif args[2] == "prohibit":
            state["routes"].append("prohibit " + bare(args[3]))
        else:
            state["routes"].append(f"{bare(args[2])} dev {args[4]} scope link")
    else:
        sys.exit("unexpected ip: " + repr(args))
elif tool == "wg" and args == ["show", "all", "peers"]:
    print("other0 different-peer\nwgclt1 test-peer")
elif tool == "systemctl" and args == ["show", "-p", "ActiveState", "proxy-unifi.service"]:
    print("ActiveState=" + state["unit"])
else:
    sys.exit("unexpected command: " + repr([tool, *args]))
path.write_text(json.dumps(state))
raise SystemExit(code)
'''

PRELUDE = r'''
set -eu
ROOT="$WORK"; ETC_DIR="$WORK/etc"; SETTINGS="$ETC_DIR/settings.env"
TXN_ROOT="$ROOT/.transactions"; TXN_MARKER="$TXN_ROOT/active"
WG_DIR="$WORK"; INGRESS_RUN="$WORK/run"; INGRESS_ACTIVE="$WORK/ingress-active"
SERVICE_USER=proxy-test SERVICE_NAME=proxy-unifi.service
SUB_USER_AGENT_DEFAULT=Happ/2.0 SUB_USER_AGENT_LEGACY_DEFAULT=proxy-unifi/1.1
ABIN="$WORK/absent"; SBIN="$ABIN"; XRAY="$ABIN"; AU_LAST="$ABIN"
TXN_DIR=""
py() { echo py >> "$WORK/py.log"; "$PYTHON" "$@"; }
have() { case "$1" in ip|wg|systemctl) [ -x "$WORK/$1" ] ;; *) return 1 ;; esac; }
id() { [ "$*" = "-u proxy-test" ] && [ "${NO_USER:-}" != 1 ] && echo 990; }
fatal() { echo "$*" >&2; exit 9; }
err() { echo "$*" >&2; }
c_ylw() { echo "$*"; }
current_engine() { echo xray; }
restart_service() { fatal "unexpected core restart"; }
service_healthy() { [ "${HEALTHY:-on}" = on ]; }
'''

RESOLVE = r'''
_gw_resolve() {
    echo "$*" >> "$WORK/resolves"
    awk -v list=",$3," 'index(list, "," $2 ",")' "$WORK/answers" 2>/dev/null || true
}
'''


class Fixture:
    def __init__(self, test, shell):
        temp = tempfile.TemporaryDirectory(prefix="proxy-gw-routes-")
        test.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.shell = shell
        self.inventory = self.work / "state.json"
        self.inventory.write_text(json.dumps({
            "rules": [], "routes": [], "calls": [], "unit": "active",
            "wg_up": True, "fail_rule": False, "fail_route": False}))
        mock = self.work / "mock"
        mock.write_text(MOCK)
        mock.chmod(0o755)
        for tool in ("ip", "wg", "systemctl"):
            (self.work / tool).symlink_to(mock)
        (self.work / "wg_public.key").write_text("test-peer\n")
        self.hosts = self.work / "hosts"
        self.hosts.write_text(HOSTS)
        self.answers = self.work / "answers"
        self.answers.write_text(ANSWERS)
        self.settings = self.work / "etc" / "settings.env"
        self.settings.parent.mkdir()
        self.error = self.work / "run" / "gw-routes.error"

    @property
    def state(self):
        return json.loads(self.inventory.read_text())

    def update(self, **changes):
        state = self.state
        state.update(changes)
        self.inventory.write_text(json.dumps(state))

    def clear(self):
        self.update(calls=[])
        for name in ("resolves", "py.log"):
            path = self.work / name
            if path.exists():
                path.unlink()

    def resolves(self):
        path = self.work / "resolves"
        return path.read_text().splitlines() if path.exists() else []

    def pins(self):
        return [line.split("\t")[:2] for line in self.hosts.read_text().splitlines() if TAG in line]

    def run(self, body, *args, real_resolver=False, **env):
        script = self.work / "case.sh"
        constants = re.search(r"^GW_TABLE=.*\n(?:GW_.*\n)+", SOURCE, re.M).group()
        constants = constants.replace('"/etc/hosts"', '"$WORK/hosts"')
        script.write_text(PRELUDE + constants + "\n" + FUNCTIONS + "\n"
                          + ("" if real_resolver else RESOLVE)
                          + "settings_defaults\nload_settings\n" + body + "\n")
        return subprocess.run(
            [self.shell, str(script), *args], text=True, capture_output=True, timeout=30,
            env={**os.environ, "WORK": str(self.work), "PYTHON": sys.executable,
                 "PATH": str(self.work) + os.pathsep + os.environ["PATH"], **env},
        )


class GatewayRoutesTests(unittest.TestCase):
    def checked(self, fixture, body, *args, **env):
        result = fixture.run(body, *args, **env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def enabled(self, shell, settings=ON):
        f = Fixture(self, shell)
        f.settings.write_text(settings)
        self.checked(f, "gw_routes_reconcile active")
        return f

    def test_defaults_cover_unifi_os_and_application_downloads(self):
        defaults = re.search(r'GW_ROUTES_DOMAINS_DEFAULT="([^"]+)"', SOURCE).group(1).split(",")
        self.assertEqual(sorted(defaults), sorted(DEFAULT_DOMAINS.split(",")))

    def test_list_saved_with_the_old_defaults_follows_the_new_defaults(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                show = 'settings_defaults; load_settings; printf "%s\\n" "$GW_ROUTES_DOMAINS"'
                f.settings.write_text(f'GW_ROUTES_DOMAINS="{OLD_DEFAULT_DOMAINS}"\n')
                self.assertEqual(self.checked(f, show), DEFAULT_DOMAINS + "\n")
                custom = OLD_DEFAULT_DOMAINS + ",updates.example.com"
                f.settings.write_text(f'GW_ROUTES_DOMAINS="{custom}"\n')
                self.assertEqual(self.checked(f, show), custom + "\n")

    def test_domains_normalize_and_deduplicate(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                valid = " Updates.Example.COM.\t,packages.example.com, updates.example.com "
                self.assertEqual(self.checked(f, '_gw_domains "$1"', valid),
                                 "updates.example.com,packages.example.com\n")

    def test_domains_reject_invalid_values(self):
        overlong = ".".join(["a" * 63] * 4)
        for shell in SHELLS:
            f = Fixture(self, shell)
            for value in ("", "localhost", "*.ui.com", "192.0.2.1", "2001:db8::1",
                          "example.com;touch bad", "example.com..", ".", overlong, "example.123"):
                with self.subTest(shell=shell, value=value):
                    result = f.run('_gw_domains "$1"', value)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(result.stdout + result.stderr, "")

    def test_settings_validate_and_round_trip(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.settings.write_text(
                    'GW_ROUTES="on"\nGW_ROUTES_DOMAINS=" Updates.EXAMPLE.com ,packages.example.com"\n'
                    'GW_ROUTES_FAIL_CLOSED="on"\n'
                    'GW_ROUTES="maybe"\nGW_ROUTES_DOMAINS="example.com;$(touch bad)"\n'
                    'GW_ROUTES_FAIL_CLOSED="maybe"\n')
                expected = "on:updates.example.com,packages.example.com:on\n"
                read = 'printf "%s:%s:%s\\n" "$GW_ROUTES" "$GW_ROUTES_DOMAINS" "$GW_ROUTES_FAIL_CLOSED"'
                self.assertEqual(self.checked(f, read + "\nsave_settings"), expected)
                self.assertEqual(self.checked(f, read), expected)

    def test_settings_load_without_starting_python(self):
        # load_settings runs on every call, the 30 s guard and 20 s watchdog included.
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.settings.write_text('GW_ROUTES_DOMAINS="a.example.com,b.example.com"\n')
                out = self.checked(f, 'echo "$GW_ROUTES_DOMAINS"\nINNER_DNS=2001:db8::1,1.1.1.1\n_gw_inner_dns')
                self.assertEqual(out, "a.example.com,b.example.com\n1.1.1.1\n")
                self.assertFalse((f.work / "py.log").exists())

    def test_cmd_set_persists_then_reconciles_without_core_restart(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                body = r'''
gw_routes_reconcile() {
    ( settings_defaults; load_settings
      printf '%s:%s:%s:%s\n' "$1" "$GW_ROUTES" "$GW_ROUTES_DOMAINS" "$GW_ROUTES_FAIL_CLOSED" )
}
gw_routes_status() { :; }
cmd_set "$@"
'''
                added = DEFAULT_DOMAINS + ",updates.example.com"
                for args, expected in (
                    (("gw-routes", "on"), f"active:on:{DEFAULT_DOMAINS}:off"),
                    (("gw-domain-add", " Updates.EXAMPLE.com "), f"active:on:{added}:off"),
                    (("gw-domain-add", "fw-update.ui.com"), f"active:on:{added}:off"),
                    (("gw-fail-closed", "on"), f"active:on:{added}:on"),
                    (("gw-domain-remove", "fw-update.ui.com"),
                     "active:on:" + added.replace("fw-update.ui.com,", "") + ":on"),
                    (("gw-domains-reset", "-"), f"active:on:{DEFAULT_DOMAINS}:on"),
                ):
                    self.assertEqual(self.checked(f, body, *args), expected + "\n")
                before = f.settings.read_text()
                for args in (("gw-routes", "auto"), ("gw-fail-closed", ""), ("gw-domain-add", "*.ui.com"),
                             ("gw-domain-add", ""), ("gw-domain-remove", "absent.example.com")):
                    self.assertEqual(f.run(body, *args).returncode, 9, args)
                    self.assertEqual(f.settings.read_text(), before)
                f.settings.write_text('GW_ROUTES_DOMAINS="only.example.com"\n')
                result = f.run(body, "gw-domain-remove", "only.example.com")
                self.assertEqual(result.returncode, 9)
                self.assertIn("keep at least one domain", result.stderr)

    def test_enable_pins_hosts_routes_the_gateway_and_skips_the_core(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = self.enabled(shell)
                self.assertEqual(f.resolves(), ["wgclt1 1.1.1.1 updates.example.com,packages.example.com"])
                text = f.hosts.read_text()
                self.assertTrue(text.startswith(HOSTS), text)   # the user's lines stay as they were
                self.assertEqual(f.pins(), [["52.41.165.175", "updates.example.com"],
                                            ["35.166.218.47", "updates.example.com"],
                                            ["52.1.2.3", "packages.example.com"]])
                self.assertEqual(sorted(f.state["routes"]), [
                    "35.166.218.47 dev wgclt1 scope link", "52.1.2.3 dev wgclt1 scope link",
                    "52.41.165.175 dev wgclt1 scope link"])
                # The goto's target exists before the goto, and the core's user skips rule 20.
                self.assertEqual(f.state["rules"], RULES)
                self.assertFalse(f.error.exists())

    def test_an_old_versions_rule_does_not_stand_in_for_ours(self):
        legacy = ["pref", "20", "fwmark", "0x8000/0x8000", "lookup", "7708"]
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.settings.write_text(ON)
                f.update(rules=[legacy])
                self.checked(f, "gw_routes_reconcile active")
                self.assertEqual(f.state["rules"], [legacy] + RULES)

    def test_no_answers_through_the_tunnel_are_reported_without_failing(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.settings.write_text(ON)
                f.answers.write_text("")
                self.checked(f, "gw_routes_reconcile active")
                self.assertEqual(f.pins(), [])
                self.assertIn("no addresses yet", f.error.read_text())
                self.assertEqual(f.state["rules"], RULES)

    def test_a_repeated_run_changes_nothing_and_starts_no_python(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = self.enabled(shell)
                before, text = f.state, f.hosts.read_text()
                f.clear()
                self.checked(f, "gw_routes_reconcile active")
                self.assertEqual(f.resolves(), [])          # asked again only after 10 minutes
                self.assertFalse((f.work / "py.log").exists())
                self.assertEqual(f.hosts.read_text(), text)
                self.assertEqual((f.state["rules"], f.state["routes"]), (before["rules"], before["routes"]))
                self.assertFalse([c for c in f.state["calls"] if c[1:3] in (["rule", "add"], ["route", "flush"])])

    def test_a_domain_change_asks_again_and_keeps_unanswered_names(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = self.enabled(shell)
                f.settings.write_text(ON.replace("updates.example.com,packages.example.com",
                                                 "packages.example.com,new.example.com"))
                f.answers.write_text("52.9.9.9 new.example.com\n")   # packages.example.com: no answer
                f.clear()
                self.checked(f, "gw_routes_reconcile active")
                self.assertEqual(f.resolves(), ["wgclt1 1.1.1.1 packages.example.com,new.example.com"])
                self.assertEqual(f.pins(), [["52.9.9.9", "new.example.com"], ["52.1.2.3", "packages.example.com"]])
                self.assertEqual(sorted(f.state["routes"]), ["52.1.2.3 dev wgclt1 scope link",
                                                             "52.9.9.9 dev wgclt1 scope link"])

    def test_proxy_down_keeps_pins_and_routes_direct_or_blocks(self):
        for shell in SHELLS:
            for closed, routes in (("off", []), ("on", ["prohibit 35.166.218.47", "prohibit 52.1.2.3",
                                                         "prohibit 52.41.165.175"])):
                with self.subTest(shell=shell, closed=closed):
                    f = self.enabled(shell, ON + f'GW_ROUTES_FAIL_CLOSED="{closed}"\n')
                    pins = f.pins()
                    f.clear()
                    self.checked(f, "gw_routes_reconcile active", HEALTHY="off")
                    self.assertEqual(f.resolves(), [])
                    self.assertEqual(f.pins(), pins)
                    self.assertEqual(sorted(f.state["routes"]), routes)
                    self.assertEqual(f.state["rules"], RULES)
                    self.checked(f, "gw_routes_reconcile active")   # back up
                    self.assertEqual(len(f.state["routes"]), 3)
                    self.assertTrue(all(" dev wgclt1 " in r for r in f.state["routes"]))

    def test_off_restores_hosts_and_removes_only_its_rules_and_routes(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = self.enabled(shell)
                f.update(rules=f.state["rules"] + [FOREIGN_RULE])
                f.settings.write_text(ON.replace('GW_ROUTES="on"', 'GW_ROUTES="off"'))
                self.checked(f, "gw_routes_reconcile active")
                self.assertEqual(f.hosts.read_text(), HOSTS)
                self.assertEqual(f.state["rules"], [FOREIGN_RULE])
                self.assertEqual(f.state["routes"], [])
                self.assertFalse((f.work / "run" / "gw-routes").exists())
                f.clear()
                self.checked(f, "gw_routes_reconcile active")   # the guard's runs while off
                self.assertEqual(f.state["calls"], [])
                self.assertFalse((f.work / "py.log").exists())

    def test_first_enable_failure_cleans_up_and_keeps_the_error(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.settings.write_text(ON)
                f.update(fail_rule=True)
                self.assertEqual(f.run("gw_routes_reconcile active").returncode, 1)
                self.assertIn("could not install the UniFi update routing rules", f.error.read_text())
                self.assertEqual(f.hosts.read_text(), HOSTS)
                self.assertEqual((f.state["rules"], f.state["routes"]), ([], []))
                self.assertFalse((f.work / "run" / "gw-routes").exists())

    def test_missing_service_account_or_resolver_is_reported(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.settings.write_text(ON)
                self.assertEqual(f.run("gw_routes_reconcile active", NO_USER="1").returncode, 1)
                self.assertIn("proxy-test account is missing", f.error.read_text())
                f.settings.write_text(ON.replace("2001:db8::1,1.1.1.1", "2001:db8::1"))
                self.assertEqual(f.run("gw_routes_reconcile active").returncode, 1)
                self.assertIn("DNS resolvers", f.error.read_text())
                self.assertEqual(f.hosts.read_text(), HOSTS)

    def test_cmd_set_rolls_back_settings_after_a_failure(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = self.enabled(shell)
                previous = f.settings.read_text()
                f.update(fail_route=True)
                f.answers.write_text(ANSWERS + "52.9.9.9 new.example.com\n")
                result = f.run("cmd_set gw-domain-add new.example.com")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("could not install the UniFi update routes", result.stderr)
                self.assertEqual(f.settings.read_text(), previous)
                self.assertNotIn("new.example.com", f.hosts.read_text())
                self.assertFalse((f.work / ".transactions" / "active").exists())

    def test_status_shows_the_path_and_warns_about_other_pins(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.hosts.write_text(HOSTS + "31.70.88.181  Updates.Example.com  # old relay\n")
                f.settings.write_text(ON)
                self.checked(f, "gw_routes_reconcile active")
                out = self.checked(f, "gw_routes_status").splitlines()
                self.assertEqual(out[0], "unifi updates: via wgclt1 (when tunnel is offline: direct WAN path via ISP), 2 domains, "
                                         f"3 addresses pinned in {f.hosts}")
                self.assertIn("other lines for updates.example.com", out[1])
                out = self.checked(f, "GW_ROUTES=off\ngw_routes_status")
                self.assertEqual(out, "unifi updates: direct (Updates > 6 sends them through the proxy)\n")

    def test_the_resolver_keeps_public_addresses_of_matching_answers(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        self.addCleanup(server.close)

        def name(text):
            return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".")) + b"\0"

        def serve():
            for _ in range(2):
                query, client = server.recvfrom(512)
                qid = struct.unpack(">H", query[:2])[0]
                question = query[12:]
                if question[:-4] == name("a.example.com"):
                    cname = name("x.cdn.example.net")
                    answers = [b"\xc0\x0c" + struct.pack(">HHIH", 5, 1, 60, len(cname)) + cname,
                               b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([93, 184, 216, 34]),
                               b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([10, 0, 0, 5])]
                    server.sendto(struct.pack(">H", qid ^ 1) + query[2:], client)   # a wrong id is ignored
                    server.sendto(struct.pack(">6H", qid, 0x8180, 1, len(answers), 0, 0)
                                  + question + b"".join(answers), client)
                else:   # NXDOMAIN
                    server.sendto(struct.pack(">6H", qid, 0x8183, 1, 0, 0, 0) + question, client)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        f = Fixture(self, SHELLS[0])
        port = server.getsockname()[1]
        out = self.checked(f, f'_gw_resolve "" 127.0.0.1:{port} a.example.com,b.example.com', real_resolver=True)
        thread.join(5)
        self.assertEqual(out, "93.184.216.34 a.example.com\n")

    def test_an_interrupted_change_never_blocks_later_commands(self):
        # A recovery that failed over these routes would stop every command,
        # turning the routes off included.
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.settings.write_text('GW_ROUTES="on"\n')
                body = r'''
txn_begin gateway-routes
GW_ROUTES=off; save_settings
TXN_DIR=""
gw_routes_reconcile() { echo "reconcile $GW_ROUTES"; return 1; }
recover_transaction
echo recovered
'''
                out = self.checked(f, body)
                self.assertEqual(out.splitlines()[-2:], ["reconcile on", "recovered"])
                self.assertFalse((f.work / ".transactions" / "active").exists())


if __name__ == "__main__":
    unittest.main()
