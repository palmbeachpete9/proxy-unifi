#!/usr/bin/env python3
"""Share-link options providers commonly add (TCP Fast Open, port hopping,
bandwidth hints, uTLS fingerprints) become what the cores actually support."""

import base64
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import quote

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import mksingbox
import mksub
import mkxray

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
SS22 = base64.urlsafe_b64encode(
    b"2022-blake3-aes-128-gcm:" + base64.b64encode(b"k" * 16)).decode().rstrip("=")
SS_LEGACY = base64.b64encode(b"aes-256-gcm:pw").decode()


def outbound(module, link):
    with contextlib.redirect_stderr(io.StringIO()):
        return module.parse_link(link)[0]


def refused(module, link):
    error = io.StringIO()
    try:
        with contextlib.redirect_stderr(error):
            module.parse_link(link)
    except SystemExit:
        return error.getvalue()
    return ""


class SingBoxLinks(unittest.TestCase):
    def test_tfo_is_accepted_and_used_only_over_tcp(self):
        for flag in ("tfo=1", "fastopen=true"):
            hy2 = outbound(mksingbox, "hysteria2://pw@example.com:443?%s#n" % flag)
            self.assertNotIn("tcp_fast_open", hy2)
            tuic = outbound(mksingbox, "tuic://%s:pw@example.com:443?%s#n" % (UUID, flag))
            self.assertNotIn("tcp_fast_open", tuic)
            ss = outbound(mksingbox, "ss://%s@example.com:8388?%s#n" % (SS22, flag))
            self.assertIs(ss["tcp_fast_open"], True)
        self.assertIn("true/false", refused(mksingbox, "hysteria2://pw@example.com:443?tfo=maybe"))

    def test_quic_links_never_request_utls(self):
        # sing-box refuses uTLS on QUIC only when a connection opens.
        hy2 = outbound(mksingbox, "hysteria2://pw@example.com:443?fp=chrome")
        tuic = outbound(mksingbox, "tuic://%s:pw@example.com:443?fingerprint=chrome" % UUID)
        self.assertNotIn("utls", hy2["tls"])
        self.assertNotIn("utls", tuic["tls"])

    def test_port_hopping_in_query_or_authority(self):
        query = outbound(mksingbox, "hysteria2://pw@example.com:443?mport=443,20000-30000&hop-interval=45s")
        self.assertEqual(query["server_port"], 443)
        self.assertEqual(query["server_ports"], ["443:443", "20000:30000"])
        self.assertEqual(query["hop_interval"], "45s")
        listed = outbound(mksingbox, "hysteria2://pw@example.com:20000-30000,40000/?sni=example.com")
        self.assertEqual(listed["server_port"], 20000)
        self.assertEqual(listed["server_ports"], ["20000:30000", "40000:40000"])
        v6 = outbound(mksingbox, "hysteria2://pw@[2001:db8::1]:443,5000-6000")
        self.assertEqual((v6["server"], v6["server_ports"]), ("2001:db8::1", ["443:443", "5000:6000"]))
        for bad in ("hysteria2://pw@example.com:443,5000-6000?mport=7000-8000",
                    "hysteria2://pw@example.com:443?mport=6000-5000",
                    "hysteria2://pw@example.com:443?mport=1-70000",
                    "hysteria2://pw@example.com:443?hop-interval=30",
                    "hysteria2://pw@example.com:443?mport=5000-6000&hop-interval=2"):
            self.assertTrue(refused(mksingbox, bad), bad)

    def test_bandwidth_hints_and_disabled_obfs(self):
        hy2 = outbound(mksingbox, "hysteria2://pw@example.com:443?upmbps=50&downmbps=200%20Mbps&obfs=none")
        self.assertEqual((hy2["up_mbps"], hy2["down_mbps"]), (50, 200))
        self.assertNotIn("obfs", hy2)
        self.assertTrue(refused(mksingbox, "hysteria2://pw@example.com:443?upmbps=fast"))
        self.assertTrue(refused(mksingbox, "hysteria2://pw@example.com:443?obfs=none&obfs-password=x"))

    def test_tuic_disable_sni_and_shadowsocks_uot(self):
        tuic = outbound(mksingbox, "tuic://%s:pw@example.com:443?disable_sni=1" % UUID)
        self.assertIs(tuic["tls"]["disable_sni"], True)
        ss = outbound(mksingbox, "ss://%s@example.com:8388?uot=1" % SS22)
        self.assertIs(ss["udp_over_tcp"], True)


class XrayLinks(unittest.TestCase):
    def test_tfo_becomes_a_socket_option(self):
        vless = outbound(mkxray, "vless://%s@example.com:443?security=tls&tfo=1" % UUID)
        self.assertEqual(vless["streamSettings"]["sockopt"], {"tcpFastOpen": True})
        plain = outbound(mkxray, "vless://%s@example.com:443?security=tls&tfo=0" % UUID)
        self.assertNotIn("sockopt", plain["streamSettings"])
        ss = outbound(mkxray, "ss://%s@example.com:8388?tfo=1&uot=1" % SS_LEGACY)
        self.assertEqual(ss["streamSettings"], {"sockopt": {"tcpFastOpen": True}})
        self.assertIs(ss["settings"]["servers"][0]["uot"], True)

    def test_legacy_vmess_grpc_mode_and_authority(self):
        def vmess(**fields):
            body = dict(add="example.com", port="443", id=UUID, net="grpc", path="svc", tls="tls", **fields)
            return "vmess://" + base64.b64encode(json.dumps(body).encode()).decode()
        grpc = outbound(mkxray, vmess(type="multi", host="auth.example.com"))["streamSettings"]["grpcSettings"]
        self.assertEqual(grpc, {"serviceName": "svc", "multiMode": True, "authority": "auth.example.com"})
        self.assertFalse(outbound(mkxray, vmess(type="gun"))["streamSettings"]["grpcSettings"]["multiMode"])
        self.assertNotIn("multiMode", outbound(mkxray, vmess(type="none"))["streamSettings"]["grpcSettings"])

    def test_engine_choice_accepts_tfo(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(mkxray.ss_info("ss://%s@example.com:8388?tfo=1" % SS22)[0], "singbox")
            self.assertEqual(mkxray.ss_info("ss://%s@example.com:8388?tfo=1" % SS_LEGACY)[0], "xray")


class SubscriptionVerdicts(unittest.TestCase):
    def test_list_matches_what_selecting_would_do(self):
        feed = "\n".join((
            "hysteria2://pw@example.com:443?tfo=1#tfo",
            "hysteria2://pw@example.com:20000-30000?sni=example.com#hopping",
            "hysteria2://pw@example.com:443?pinSHA256=ab#pinned",
            "vless://%s@example.com:443?security=tls&tfo=1#vless" % UUID,
            "ss://%s@example.com:8388?tfo=1&uot=1#ss22" % SS22,
            "ss://%s@example.com:8388?fastopen=1#legacy" % SS_LEGACY,
            "ss://%s@example.com:8388?tfo=maybe#bad-tfo" % SS22,
        )).encode()
        nodes = {n["label"]: n for n in mksub.process_body(feed)["nodes"]}
        self.assertTrue(nodes["tfo"]["recognized"], nodes["tfo"])
        self.assertTrue(nodes["hopping"]["recognized"], nodes["hopping"])
        self.assertTrue(nodes["vless"]["recognized"], nodes["vless"])
        self.assertTrue(nodes["ss22"]["recognized"], nodes["ss22"])
        self.assertTrue(nodes["legacy"]["recognized"], nodes["legacy"])
        self.assertIn("true/false", nodes["bad-tfo"]["reason"])
        self.assertFalse(nodes["pinned"]["recognized"])
        self.assertIn("pinSHA256", nodes["pinned"]["reason"])


class ProviderInputHardening(unittest.TestCase):
    def test_case_variant_download_settings_are_refused(self):
        def xhttp(extra):
            return "vless://%s@example.com:443?security=tls&type=xhttp&extra=%s" % (
                UUID, quote(json.dumps(extra)))
        self.assertEqual(refused(mkxray, xhttp({"downloadSettings": {"address": "cdn.example.com"}})), "")
        for extra in ({"downloadSettings": {"Address": "127.0.0.1", "port": 443}},
                      {"downloadSettings": {"address": "cdn.example.com", "Port": 0}},
                      {"DownloadSettings": {"address": "127.0.0.1"}}):
            self.assertIn("must be spelled", refused(mkxray, xhttp(extra)), extra)

    def test_decoded_control_characters_are_refused(self):
        self.assertIn("control", refused(mkxray, "vless://%s@example.com:443?security=tls&sni=a%%0Ab" % UUID))
        self.assertIn("control", refused(mksingbox, "hysteria2://pw@example.com:443?sni=a%0D%0Ab"))
        self.assertIn("control", refused(mkxray, "vless://%s@example.com:443?security=tls&type=xhttp"
                                          "&extra=%s" % (UUID, quote('{"headers":{"X":"a\\nb"}}'))))
        legacy = dict(add="example.com", port="443", id=UUID, net="ws", host="a\r\nb")
        link = "vmess://" + base64.b64encode(json.dumps(legacy).encode()).decode()
        self.assertIn("control", refused(mkxray, link))

    def test_saved_catalog_verdicts_are_recomputed(self):
        link = "vless://%s@127.0.0.1:443?security=tls#loopback" % UUID
        node = {"id": "a" * 64, "n": 1, "scheme": "vless", "link": link, "label": "loopback",
                "server": "127.0.0.1:443", "recognized": True, "engine": "xray", "reason": "",
                "variant": ""}
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "catalog.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"schema": mksub.SCHEMA_VERSION, "meta": {}, "nodes": [node]}, fh)
            loaded = mksub._load(path)["nodes"][0]
        self.assertFalse(loaded["recognized"])
        self.assertIn("non-public", loaded["reason"])

    def test_direct_egress_warning_follows_the_protocol(self):
        profile = {
            "inbounds": [{"protocol": "socks", "tag": "socks", "port": 10808}],
            "outbounds": [{"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{
                               "address": "example.com", "port": 443,
                               "users": [{"id": UUID, "encryption": "none"}]}]}},
                          {"protocol": "freedom", "tag": "plain"}],
            "routing": {"rules": [{"type": "field", "domain": ["full:x.example"],
                                   "outboundTag": "plain"}]},
        }
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertIn("direct bypass", mksub._classify_profile(profile)[1])
            profile["routing"]["rules"][0]["outboundTag"] = "proxy"
            self.assertEqual(mksub._classify_profile(profile)[1], "")

    def test_unterminated_osc_runs_are_stripped(self):
        self.assertNotIn("\x1b", mksub.clean("\x1b]x" * 1000 + "ok\x1b]0;t\x07!"))
        self.assertEqual(mksub.clean("a\x1b]0;title\x07b"), "ab")


def ss(method, query=""):
    return "ss://%s@example.com:8388%s#n" % (
        base64.urlsafe_b64encode(method.encode() + b":pw").decode().rstrip("="), query)


OBFS = "/?plugin=" + quote("obfs-local;obfs=http;obfs-host=example.com", safe="")


class ShadowsocksCiphers(unittest.TestCase):
    """A Shadowsocks node goes to a core that runs its cipher, and one no core
    should run is refused when listed, not when selected."""

    def engine(self, link):
        with contextlib.redirect_stderr(io.StringIO()):
            return mkxray.ss_info(link)[0]

    def test_each_cipher_goes_to_a_core_that_runs_it(self):
        self.assertEqual(self.engine(ss("aes-256-gcm")), "xray")
        self.assertEqual(self.engine(ss("AES-256-GCM")), "xray")
        self.assertEqual(self.engine(ss("aes-192-gcm")), "singbox")
        self.assertEqual(self.engine(ss("chacha20-poly1305", OBFS)), "singbox")
        self.assertEqual(outbound(mksingbox, ss("AES-256-GCM", OBFS))["method"], "aes-256-gcm")
        self.assertEqual(outbound(mksingbox, ss("chacha20-poly1305", OBFS))["method"],
                         "chacha20-ietf-poly1305")

    def test_ciphers_without_integrity_are_refused_when_listed(self):
        feed = "\n".join(ss(method, query) for method, query in (
            ("aes-256-cfb", ""), ("none", ""), ("rc4-md5", OBFS), ("chacha20-ietf", ""),
            ("aes-256-gcm", ""))).encode()
        nodes = mksub.process_body(feed)["nodes"]
        self.assertEqual([n["recognized"] for n in nodes], [False] * 4 + [True])
        for node in nodes[:4]:
            self.assertIn("cipher", node["reason"])
        self.assertIn("not supported", refused(mkxray, ss("aes-256-cfb")))

    def test_outline_keys(self):
        self.assertEqual(self.engine(ss("chacha20-ietf-poly1305", "/?outline=1")), "xray")
        prefix = ss("chacha20-ietf-poly1305", "/?outline=1&prefix=%16%03%01")
        self.assertIn("salt prefix", refused(mkxray, prefix))
        node = mksub.process_body((prefix + "\n" + ss("aes-256-gcm")).encode())["nodes"][0]
        self.assertFalse(node["recognized"])
        self.assertIn("salt prefix", node["reason"])


class CoresAcceptTheConfigs(unittest.TestCase):
    """With the pinned cores in tests/.cache (run.sh --download), the generated
    configs must also pass the cores' own checks."""

    def run_check(self, args, config):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "c.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(config, fh)
            done = subprocess.run(args + [path], capture_output=True, text=True, timeout=60)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_sing_box_check(self):
        core = ROOT / "tests" / ".cache" / "sing-box"
        if not core.exists():
            self.skipTest("no cached sing-box")
        for link in ("hysteria2://pw@example.com:443?tfo=1&fp=chrome&mport=443,20000-30000"
                     "&hop-interval=30&upmbps=50&downmbps=200",
                     "tuic://%s:pw@example.com:443?fastopen=1&disable_sni=1" % UUID,
                     "ss://%s@example.com:8388?tfo=1&uot=1" % SS22,
                     ss("AES-256-GCM", OBFS), ss("chacha20-poly1305", OBFS), ss("aes-192-gcm")):
            config = {"outbounds": [outbound(mksingbox, link)]}
            self.run_check([str(core), "check", "-c"], config)

    def test_xray_check(self):
        core = ROOT / "tests" / ".cache" / "xray"
        if not core.exists() or not shutil.which(str(core)):
            self.skipTest("no cached xray")
        for link in ("vless://%s@example.com:443?security=tls&tfo=1" % UUID,
                     "ss://%s@example.com:8388?tfo=1&uot=1" % SS_LEGACY,
                     ss("AES-256-GCM"), ss("chacha20-poly1305", "/?outline=1")):
            config = {"outbounds": [outbound(mkxray, link)]}
            self.run_check([str(core), "run", "-test", "-config"], config)


if __name__ == "__main__":
    unittest.main()
