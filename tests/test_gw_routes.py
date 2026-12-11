#!/usr/bin/env python3
"""Exercise gateway domain routes with isolated firewall and routing state."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "src" / "proxy-unifi").read_text(encoding="utf-8")
SHELLS = list(dict.fromkeys(filter(None, (shutil.which("sh"), shutil.which("dash")))))
DEFAULT_DOMAINS = "fw-update.ui.com,fw-download.ui.com,apt.artifacts.ui.com"
OUT, NAT, V6 = "PROXY_UNIFI_GW", "PROXY_UNIFI_GW_NAT", "PROXY_UNIFI_GW6"
OWNER = ["-m", "owner", "--uid-owner", "proxy-test", "-j", "RETURN"]
LOOPBACK = ["-o", "lo", "-j", "RETURN"]
FOREIGN = ["-j", "MARK", "--set-xmark", "0x4/0x4"]
POLICY = ["pref", "20", "fwmark", "0x8000/0x8000", "lookup", "7708"]
PROHIBIT = "prohibit default metric 1000"
CONF = "ipset=/updates.example.com/packages.example.com/pu_gw_v4,pu_gw_v6\n"
SERVER = "server=/updates.example.com/packages.example.com/1.1.1.1@wgclt1\n"


def function(name):
    start = re.search(r"^" + re.escape(name) + r"\(\)\s*\{[^\n]*", SOURCE, re.M)
    if re.search(r"\}\s*(?:#.*)?$", start.group()):
        return start.group()
    end = re.search(r"^\}", SOURCE[start.end():], re.M)
    return SOURCE[start.start():start.end() + end.end()]


FUNCTIONS = "\n".join(function(name) for name in (
    "settings_defaults", "_uint", "_in_range", "_gw_domains", "load_settings",
    "save_settings", "atomic_write", "fsync_dir", "fsync_tree", "txn_begin", "txn_commit",
    "txn_rollback", "restore_transaction_files", "restore_runtime_state",
    "_unit_state", "ingress_active", "unifi_client_if",
    "_gw_rule", "_gw_chain_down", "_gw_error", "_gw_dnsmasq_ps", "_gw_dnsmasq_dir",
    "_gw_dnsmasq_reload", "_gw_dnsmasq_apply", "gw_routes_down", "_gw_kernel_down", "_gw_output_jump",
    "_gw_output_rules", "_gw_ipv6_rules", "_gw_route_path", "_gw_inner_dns",
    "gw_routes_reconcile", "_gw_reconcile", "gw_routes_status", "cmd_set", "cmd_status",
))

MOCK = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

work = Path(os.environ["WORK"])
path = work / "state.json"
state = json.loads(path.read_text())
tool = Path(sys.argv[0]).name
args = sys.argv[1:]
state["calls"].append([tool, *args])
code = 0

if tool in ("iptables", "ip6tables"):
    if args[0] == "-w":
        args.pop(0)
    table = "filter"
    if args[0] == "-t":
        table, args = args[1], args[2:]
    chains = state[tool][table]
    op, chain, *rule = args
    if op == "-N":
        if chain in chains:
            code = 1
        else:
            chains[chain] = []
    elif chain not in chains:
        code = 1
    elif op == "-S":
        for entry in chains[chain]:
            print("-A", chain, *entry)
    elif op == "-C":
        code = int(rule not in chains[chain])
    elif op == "-A":
        chains[chain].append(rule)
    elif op == "-I":
        chains[chain].insert(0, rule[1:] if rule[:1] == ["1"] else rule)
    elif op == "-D":
        if rule in chains[chain]:
            chains[chain].remove(rule)
        else:
            code = 1
    elif op == "-F":
        chains[chain].clear()
    elif op == "-X":
        if chains[chain] or any(["-j", chain] in rules for rules in chains.values()):
            code = 1
        else:
            del chains[chain]
    else:
        sys.exit("unexpected firewall operation: " + repr(args))
elif tool == "ip":
    if args == ["-o", "link", "show", "dev", "pu-lr0", "up"]:
        if state["lan_up"]:
            print("5: pu-lr0: <BROADCAST,UP>")
    elif args == ["-o", "link", "show", "dev", "wgclt1", "up"]:
        if state["wg_up"]:
            print("4: wgclt1: <POINTOPOINT,UP>")
    elif args[:1] == ["rule"]:
        _, op, *rule = args
        if op == "show":
            for pref, priority, fwmark, mark, lookup, table in state["rules"]:
                print(f"{priority}:\tfrom all {fwmark} {mark} {lookup} {table}")
        elif op == "add":
            state["rules"].append(rule)
        elif op == "del":
            if rule in state["rules"]:
                state["rules"].remove(rule)
            else:
                code = 1
        else:
            sys.exit("unexpected ip rule: " + repr(args))
    elif args[:1] == ["route"]:
        _, op, *route = args
        table = route.index("table")
        assert route[table + 1] == "7708", args
        if op == "show":
            print("\n".join(state["routes"].values()))
        elif op == "flush":
            state["routes"].clear()
        else:
            entries = route[:table] + route[table + 2:]
            key = "prohibit" if entries[0] == "prohibit" else "default"
            if op == "replace":
                state["routes"][key] = " ".join(entries)
            elif op == "del":
                code = int(state["routes"].pop(key, None) is None)
            else:
                sys.exit("unexpected ip route: " + repr(args))
    else:
        sys.exit("unexpected ip operation: " + repr(args))
elif tool == "ipset":
    op, name, *options = args
    sets = state["sets"]
    if op == "create":
        sets.setdefault(name, {"family": options[2], "count": 0})
    elif name not in sets:
        code = 1
    elif op == "flush":
        sets[name]["count"] = 0
    elif op == "destroy":
        del sets[name]
    elif op == "list":
        print(f"Number of entries: {sets[name]['count']}")
    else:
        sys.exit("unexpected ipset operation: " + repr(args))
elif tool == "wg" and args == ["show", "all", "peers"]:
    print("other0 different-peer")
    print("wgclt1 test-peer")
elif tool == "systemctl":
    if args == ["is-active", "--quiet", "dnsmasq.service"]:
        code = int(not state.get("dnsmasq_service", True))
    elif args == ["restart", "dnsmasq.service"]:
        conf = work / "dnsmasq" / "99-proxy-unifi-gw.conf"
        state["restarts"].append(conf.read_text() if conf.exists() else None)
        if state["fail_restart"]:
            state["fail_restart"] = False
            code = 1
    elif args == ["show", "-p", "ActiveState", "proxy-unifi.service"]:
        print("ActiveState=" + state["unit"])
    elif args == ["is-active", "proxy-unifi.service"]:
        print(state["unit"])
    elif args == ["is-enabled", "proxy-unifi.service"]:
        print("enabled")
    else:
        path.write_text(json.dumps(state))
        sys.exit("unexpected systemctl operation: " + repr(args))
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
INGRESS_LR=pu-lr0 INGRESS_LR_NS_IP=169.254.77.6
SERVICE_USER=proxy-test SERVICE_NAME=proxy-unifi.service
SUB_USER_AGENT_DEFAULT=Happ/2.0 SUB_USER_AGENT_LEGACY_DEFAULT=proxy-unifi/1.1
ABIN="$WORK/absent"; SBIN="$ABIN"; XRAY="$ABIN"; AU_LAST="$ABIN"
TXN_DIR=""
py() { python3 "$@"; }
have() {
    case "$1" in
        iptables|ip6tables|ip|ipset|wg|systemctl) [ -x "$WORK/$1" ] ;;
        *) return 1 ;;
    esac
}
fatal() { echo "$*" >&2; exit 9; }
err() { echo "$*" >&2; }
c_ylw() { echo "$*"; }
_ipv6_enabled() { [ "${IPV6:-off}" = on ]; }
_ingress_rt_blocker() { :; }
current_engine() { echo "${ENGINE:-xray}"; }
current_protocol() { echo vless; }
installed_version_text() { echo fixture; }
current_server() { echo example.com; }
wg_endpoint() { echo localhost; }
engine_label() { echo fixture; }
fw_is_locked() { return 0; }
ingress_handshake_age() { :; }
ingress_rt_status() { :; }
ingress_udp_conflicts() { :; }
restart_service() { fatal "unexpected core restart"; }
service_healthy() { [ "${HEALTHY:-on}" = on ]; }
'''


class Fixture:
    def __init__(self, test, shell):
        temp = tempfile.TemporaryDirectory(prefix="proxy-gw-routes-")
        test.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.shell = shell
        self.inventory = self.work / "state.json"
        self.initial = {
            "iptables": {"mangle": {"OUTPUT": [FOREIGN]},
                         "nat": {"POSTROUTING": []}},
            "ip6tables": {"filter": {"OUTPUT": []}},
            "rules": [], "routes": {}, "sets": {}, "calls": [], "restarts": [],
            "unit": "active", "wg_up": True, "lan_up": False, "fail_restart": False,
        }
        self.inventory.write_text(json.dumps(self.initial))
        mock = self.work / "mock"
        mock.write_text(MOCK)
        mock.chmod(0o755)
        for tool in ("iptables", "ip6tables", "ip", "ipset", "wg", "systemctl"):
            (self.work / tool).symlink_to(mock)
        (self.work / "wg_public.key").write_text("test-peer\n")
        dnsmasq = self.work / "dnsmasq"
        dnsmasq.mkdir()
        self.conf = dnsmasq / "99-proxy-unifi-gw.conf"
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

    def run(self, body, *args, **env):
        script = self.work / "case.sh"
        constants = re.search(r"^GW_MARK=.*\n(?:GW_.*\n)+", SOURCE, re.M).group()
        constants = constants.replace('"/run/dnsmasq', '"$WORK/run/dnsmasq')
        script.write_text(PRELUDE + constants + "\n" + FUNCTIONS
                          + "\nsettings_defaults\nload_settings\n" + body + "\n")
        return subprocess.run(
            [self.shell, str(script), *args], text=True, capture_output=True, timeout=30,
            env={**os.environ, "WORK": str(self.work), "GW_DNSMASQ_DIR": str(self.conf.parent),
                 "PATH": str(self.work) + os.pathsep + os.environ["PATH"],
                 "IPV6": "off", "ENGINE": "xray", **env},
        )


class GatewayRoutesTests(unittest.TestCase):
    def checked(self, fixture, body, *args, **env):
        result = fixture.run(body, *args, **env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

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
                    'GW_ROUTES_FAIL_CLOSED="maybe"\n'
                )
                expected = "on:updates.example.com,packages.example.com:on\n"
                read = 'printf "%s:%s:%s\\n" "$GW_ROUTES" "$GW_ROUTES_DOMAINS" "$GW_ROUTES_FAIL_CLOSED"'
                self.assertEqual(self.checked(f, read + "\nsave_settings"), expected)
                self.assertEqual(self.checked(f, read), expected)
                for key, value in zip(("GW_ROUTES", "GW_ROUTES_DOMAINS", "GW_ROUTES_FAIL_CLOSED"),
                                      expected.strip().split(":")):
                    self.assertIn(f'{key}="{value}"\n', f.settings.read_text())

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
                for args, expected in (
                    (("gw-routes", "on"), f"active:on:{DEFAULT_DOMAINS}:off"),
                    (("gw-domains", " Updates.EXAMPLE.com "), "active:on:updates.example.com:off"),
                    (("gw-fail-closed", "on"), "active:on:updates.example.com:on"),
                    (("gw-domains", ""), f"active:on:{DEFAULT_DOMAINS}:on"),
                ):
                    self.assertEqual(self.checked(f, body, *args), expected + "\n")
                before = f.settings.read_text()
                for args in (("gw-routes", "auto"), ("gw-fail-closed", ""), ("gw-domains", "*.ui.com")):
                    self.assertEqual(f.run(body, *args).returncode, 9)
                    self.assertEqual(f.settings.read_text(), before)
                self.assertEqual(f.state["calls"], [
                    ["systemctl", "show", "-p", "ActiveState", "proxy-unifi.service"]
                ] * 4)

    def test_dnsmasq_forwarding_and_idempotence(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                body = (
                    'GW_ROUTES=on\nGW_ROUTES_DOMAINS=updates.example.com,packages.example.com\n'
                    'INNER_DNS="$1"\ngw_routes_reconcile active'
                )
                dns = "2001:db8::1,1.1.1.1,8.8.8.8"
                self.checked(f, body + "\ngw_routes_reconcile active", dns)
                self.assertEqual(f.conf.read_text(), CONF + SERVER)
                self.assertEqual(f.state["restarts"], [CONF + SERVER])
                self.assertEqual(f.state["rules"], [POLICY])

                self.checked(f, body, "2001:db8::1")
                self.assertEqual(f.conf.read_text(), CONF)
                self.checked(f, body, dns)
                f.update(wg_up=False)
                self.checked(f, body, dns)
                self.assertEqual(f.conf.read_text(), CONF)
                self.assertEqual(f.state["restarts"], [CONF + SERVER, CONF, CONF + SERVER, CONF])

    def test_supervised_dnsmasq_directory_detection_restart_and_cleanup(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.update(dnsmasq_service=False)
                run = f.work / "run"
                dhcp = run / "dnsmasq.dhcp.conf.d"
                legacy = run / "dnsmasq.conf.d"
                custom = run / "custom"
                for directory in (dhcp, legacy, custom):
                    directory.mkdir(parents=True, exist_ok=True)
                named = f.conf.name
                mocks = r'''
pid=1234
ps() {
    [ "$*" = "-eo pid=,stat=,args=" ] || exit 10
    echo "100 S /usr/sbin/ubios-udapi-server --conf-dir=$WORK/run/custom"
    echo "101 Z /usr/sbin/dnsmasq --conf-dir=$WORK/run/custom"
    echo "$pid S /usr/sbin/dnsmasq --conf-dir=$WORK/run/missing ${DNSMASQ_ARGS:-}"
}
kill() {
    [ "$*" = "-TERM $pid" ] || exit 11
    echo "$*" >> "$WORK/signals"
    if [ "${RESPAWN:-on}" = on ]; then pid=$((pid + 1)); fi
}
sleep() { echo "$*" >> "$WORK/sleeps"; }
'''
                env = {"GW_DNSMASQ_DIR": ""}
                detect = mocks + "_gw_dnsmasq_dir"
                self.assertEqual(self.checked(f, detect, **env), f"{dhcp}\n")
                self.assertEqual(self.checked(f, detect, **env, DNSMASQ_ARGS=f"--conf-dir={custom},*.conf"),
                                 f"{custom}\n")
                self.assertEqual(self.checked(f, detect, **env, DNSMASQ_ARGS=f"--conf-dir {custom},*.conf"),
                                 f"{custom}\n")
                self.assertEqual(self.checked(f, detect, GW_DNSMASQ_DIR=str(legacy),
                                              DNSMASQ_ARGS=f"--conf-dir={custom}"), f"{legacy}\n")
                dhcp.rmdir()
                self.assertEqual(self.checked(f, detect, **env), f"{legacy}\n")
                dhcp.mkdir()

                body = mocks + 'GW_ROUTES=on\ngw_routes_reconcile active'
                self.checked(f, body, **env)
                previous = (dhcp / named).read_text()
                self.assertIn("server=", previous)
                self.assertEqual((f.work / "signals").read_text(), "-TERM 1234\n")
                self.assertEqual(f.state["restarts"], [])

                result = f.run(mocks + 'GW_ROUTES=on\ngw_routes_reconcile inactive', **env, RESPAWN="off")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((dhcp / named).read_text(), previous)
                self.assertEqual((f.work / "sleeps").read_text().splitlines(), ["1"] * 7)

                (legacy / named).write_text("stale config\n")
                self.checked(f, mocks + "gw_routes_down", **env)
                self.assertFalse((dhcp / named).exists())
                self.assertFalse((legacy / named).exists())
                self.assertEqual(f.state["routes"], {})

    def test_dnsmasq_restart_failure_restores_previous_drop_in(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.conf.write_text(CONF)
                f.update(fail_restart=True)
                result = f.run(
                    "GW_ROUTES=on\nGW_ROUTES_DOMAINS=updates.example.com,packages.example.com\n"
                    "INNER_DNS=1.1.1.1\ngw_routes_reconcile active"
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(f.conf.read_text(), CONF)
                self.assertEqual(f.state["routes"], {})
                self.assertEqual(f.state["rules"], [])
                self.assertEqual(f.state["iptables"], f.initial["iptables"])
                self.assertEqual(f.state["restarts"], [CONF + SERVER, CONF])
                error = "could not apply gateway routes to dnsmasq"
                self.assertEqual(f.error.read_text(), error + "\n")
                self.assertIn("gw routes error: " + error, self.checked(f, "GW_ROUTES=on\ncmd_status"))

    def test_paths_policy_routes_exemptions_and_status(self):
        def status(path, fail_closed="off"):
            return (f"gw routes: enabled, {path}, fail-closed={fail_closed}, domains={DEFAULT_DOMAINS}, "
                    "resolved IPv4=0 IPv6=0, IPv6 policy: disabled")

        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                self.assertIn(f"gw routes: disabled, fail-closed=off, domains={DEFAULT_DOMAINS}",
                              self.checked(f, "cmd_status").splitlines())
                f.update(lan_up=True)
                out = self.checked(f, "GW_ROUTES=on LAN_ROUTE=on\n: > \"$INGRESS_ACTIVE\"\n"
                                      "gw_routes_reconcile active\ncmd_status")
                self.assertIn(status("pu-lr0"), out.splitlines())
                state = f.state
                self.assertEqual(state["routes"], {"default": "default via 169.254.77.6 dev pu-lr0 metric 10"})
                self.assertEqual(state["rules"], [POLICY])
                mangle = state["iptables"]["mangle"]
                self.assertEqual(mangle["OUTPUT"], [["-j", OUT], FOREIGN])
                self.assertEqual(mangle[OUT][-1], [
                    "-m", "set", "--match-set", "pu_gw_v4", "dst", "-j", "MARK", "--set-xmark", "0x8000/0x8000"
                ])
                self.assertCountEqual(mangle[OUT][:-1], [OWNER, LOOPBACK] + [
                    ["-d", net, "-j", "RETURN"] for net in
                    ("10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
                     "192.168.0.0/16", "224.0.0.0/4")
                ])
                self.assertEqual(state["iptables"]["nat"][NAT], [])

                out = self.checked(f, 'GW_ROUTES=on GW_ROUTES_FAIL_CLOSED=on\n'
                                      'rm -f "$INGRESS_ACTIVE"\ngw_routes_reconcile active\ncmd_status',
                                   ENGINE="awg")
                self.assertIn(status("wgclt1", "on"), out.splitlines())
                self.assertEqual(f.state["routes"], {
                    "default": "default dev wgclt1 metric 10", "prohibit": PROHIBIT
                })
                self.assertEqual(f.state["iptables"]["nat"], {
                    "POSTROUTING": [["-j", NAT]],
                    NAT: [["-o", "wgclt1", "-m", "mark", "--mark", "0x8000/0x8000", "-j", "MASQUERADE"]],
                })

                f.update(unit="inactive")
                out = self.checked(f, "GW_ROUTES=on GW_ROUTES_FAIL_CLOSED=on\n"
                                      "gw_routes_reconcile inactive\ncmd_status")
                self.assertIn(status("down (fail-closed)", "on"), out.splitlines())
                self.assertEqual(f.state["routes"], {"prohibit": PROHIBIT})
                self.assertEqual(f.state["iptables"]["nat"][NAT], [])

                out = self.checked(f, "GW_ROUTES=on\ngw_routes_reconcile inactive\ncmd_status")
                self.assertIn(status("down (fail-open)"), out.splitlines())
                self.assertEqual(f.state["routes"], {})
                self.assertEqual(f.state["rules"], [POLICY])

    def test_ipv6_rejection_is_removed_when_ipv6_is_disabled(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                body = "GW_ROUTES=on\ngw_routes_reconcile active"
                out = self.checked(f, body + "\ncmd_status", IPV6="on")
                self.assertIn("IPv6 policy: reject -> IPv4 fallback", out)
                rules = f.state["ip6tables"]["filter"]
                self.assertEqual(rules["OUTPUT"], [["-j", V6]])
                self.assertCountEqual(rules[V6][:-1], [OWNER, LOOPBACK])
                self.assertEqual(rules[V6][-1], [
                    "-m", "set", "--match-set", "pu_gw_v6", "dst", "-j", "REJECT",
                    "--reject-with", "icmp6-addr-unreachable",
                ])
                self.checked(f, body)
                self.assertEqual(f.state["ip6tables"], f.initial["ip6tables"])

    def test_output_jumps_are_inserted_first_and_repaired(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                state = f.state
                state["ip6tables"]["filter"]["OUTPUT"].append(FOREIGN)
                f.update(ip6tables=state["ip6tables"])
                body = "GW_ROUTES=on\ngw_routes_reconcile active"
                for tool, table, chain in (("iptables", "mangle", OUT), ("ip6tables", "filter", V6)):
                    with self.subTest(tool=tool):
                        self.checked(f, body, IPV6="on")
                        state = f.state
                        insert = [tool, "-w", "-t", table, "-I", "OUTPUT", "1", "-j", chain]
                        self.assertIn(insert, state["calls"])
                        self.assertEqual(state[tool][table]["OUTPUT"], [["-j", chain], FOREIGN])
                        state[tool][table]["OUTPUT"].reverse()
                        f.update(**{tool: state[tool]})
                        self.checked(f, body, IPV6="on")
                        self.assertEqual(f.state[tool][table]["OUTPUT"], [["-j", chain], FOREIGN])
                        self.assertEqual(f.state["calls"].count(insert), 2)

    def test_active_unhealthy_core_with_live_interfaces(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.update(lan_up=True)
                body = (
                    'GW_ROUTES=on LAN_ROUTE=on\n: > "$INGRESS_ACTIVE"\n'
                    'gw_routes_reconcile active'
                )
                self.checked(f, body)
                self.assertIn("server=", f.conf.read_text())
                self.checked(f, body, HEALTHY="off")
                self.assertEqual(f.state["routes"], {})
                self.assertNotIn("server=", f.conf.read_text())
                self.checked(f, "GW_ROUTES_FAIL_CLOSED=on\n" + body, HEALTHY="off")
                self.assertEqual(f.state["routes"], {"prohibit": PROHIBIT})

    def test_cmd_set_rolls_back_settings_and_live_state(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                previous = '# preserve exact contents\nGW_ROUTES="on"\n'
                f.settings.write_text(previous)
                self.checked(f, "gw_routes_reconcile active")
                before = f.state
                conf = f.conf.read_text()
                f.update(fail_restart=True)
                result = f.run("cmd_set gw-domains replacement.example.com")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("could not apply gateway routes to dnsmasq", result.stderr)
                self.assertEqual(f.settings.read_text(), previous)
                self.assertEqual(f.conf.read_text(), conf)
                for key in ("iptables", "ip6tables", "rules", "routes", "sets"):
                    self.assertEqual(f.state[key], before[key], key)
                self.assertFalse((f.work / ".transactions" / "active").exists())

    def test_unhealthy_core_with_dnsmasq_restart_failure_withdraws_tunnel(self):
        for shell in SHELLS:
            for fail_closed in ("off", "on"):
                with self.subTest(shell=shell, fail_closed=fail_closed):
                    f = Fixture(self, shell)
                    body = "GW_ROUTES=on\ngw_routes_reconcile active"
                    self.checked(f, body)
                    self.assertIn("server=", f.conf.read_text())
                    self.assertIn("default", f.state["routes"])
                    f.update(fail_restart=True)
                    result = f.run(f"GW_ROUTES_FAIL_CLOSED={fail_closed}\n" + body, HEALTHY="off")
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn("could not apply gateway routes to dnsmasq", f.error.read_text())
                    expected = {"prohibit": PROHIBIT} if fail_closed == "on" else {}
                    self.assertEqual(f.state["routes"], expected)
                    self.assertEqual(f.state["iptables"]["nat"][NAT], [])

    def test_failed_domain_change_preserves_resolved_addresses(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.settings.write_text('GW_ROUTES="on"\n')
                self.checked(f, "gw_routes_reconcile active")
                conf = f.conf.read_text()
                sets = f.state["sets"]
                sets["pu_gw_v4"]["count"] = 2
                sets["pu_gw_v6"]["count"] = 1
                f.update(sets=sets)
                result = f.run('_gw_output_rules() { [ "$GW_ROUTES_DOMAINS" != replacement.example.com ]; }\n'
                               'cmd_set gw-domains replacement.example.com')
                self.assertEqual(result.returncode, 1)
                self.assertIn("could not install gateway OUTPUT rules", result.stderr)
                self.assertEqual(f.conf.read_text(), conf)
                self.assertEqual(f.state["sets"], sets)
                self.checked(f, "cmd_set gw-domains replacement.example.com")
                self.assertEqual([entry["count"] for entry in f.state["sets"].values()], [0, 0])

    def test_first_enable_failure_cleans_up_and_keeps_error(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                f.update(fail_restart=True)
                result = f.run("GW_ROUTES=on\ngw_routes_reconcile active", IPV6="on")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("could not apply gateway routes to dnsmasq", f.error.read_text())
                self.assertFalse((f.error.parent / "gw-routes").exists())
                self.assertFalse(f.conf.exists())
                for key in ("iptables", "ip6tables", "rules", "routes", "sets"):
                    self.assertEqual(f.state[key], f.initial[key], key)

    def test_cmd_set_rolls_back_first_enable_after_live_rule_failure(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                result = f.run('_gw_output_rules() { return 1; }\ncmd_set gw-routes on')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("could not install gateway OUTPUT rules", result.stderr)
                self.assertFalse(f.settings.exists())
                self.assertFalse(f.conf.exists())
                self.assertFalse((f.work / ".transactions" / "active").exists())
                for key in ("iptables", "ip6tables", "rules", "routes", "sets"):
                    self.assertEqual(f.state[key], f.initial[key], key)

    def test_down_clears_gateway_state_and_is_safe_to_repeat(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                self.checked(f, "gw_routes_down")
                self.assertEqual(f.state, f.initial)

                self.checked(f, "GW_ROUTES=on GW_ROUTES_FAIL_CLOSED=on\ngw_routes_reconcile active", IPV6="on")
                self.assertEqual(f.state["sets"], {
                    "pu_gw_v4": {"family": "inet", "count": 0},
                    "pu_gw_v6": {"family": "inet6", "count": 0},
                })
                self.assertTrue(f.conf.is_file())
                f.error.write_text("test error\n")
                self.checked(f, "gw_routes_down", IPV6="on")
                for key in ("iptables", "ip6tables", "rules", "routes", "sets"):
                    self.assertEqual(f.state[key], f.initial[key], key)
                self.assertFalse(f.conf.exists())
                self.assertFalse(f.error.exists())
                self.assertFalse((f.error.parent / "gw-routes").exists())
                self.assertIsNone(f.state["restarts"][-1])

                before = f.state
                self.checked(f, "gw_routes_down")
                self.assertEqual(f.state, before)

    def test_down_clears_gateway_state_after_dnsmasq_restart_failure(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                f = Fixture(self, shell)
                self.checked(f, "GW_ROUTES=on GW_ROUTES_FAIL_CLOSED=on\ngw_routes_reconcile active", IPV6="on")
                f.update(fail_restart=True)
                result = f.run("gw_routes_down")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("could not remove gateway routes from dnsmasq", f.error.read_text())
                self.assertFalse(f.conf.exists())
                self.assertFalse((f.error.parent / "gw-routes").exists())
                for key in ("iptables", "ip6tables", "rules", "routes", "sets"):
                    self.assertEqual(f.state[key], f.initial[key], key)
                self.assertIsNone(f.state["restarts"][-1])


if __name__ == "__main__":
    unittest.main()
