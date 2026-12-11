#!/usr/bin/env python3
"""Provider profiles, links and headers cannot reach the gateway's own or LAN
services, skip TLS checks, read local files, or crash a refresh."""

import base64
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import unittest
from urllib.parse import quote, urlencode

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import mkjson
import mksingbox
import mksub
import mkxray
import proxylib

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"


def profile(**extra):
    cfg = {
        "inbounds": [{"protocol": "socks", "tag": "socks", "listen": "127.0.0.1", "port": 10808}],
        "outbounds": [{"protocol": "vless", "tag": "proxy",
                       "settings": {"vnext": [{"address": "proxy.example.com", "port": 443}]}},
                      {"protocol": "freedom", "tag": "direct"}],
    }
    cfg.update(extra)
    return cfg


def refusal(function, *args):
    error = io.StringIO()
    try:
        with contextlib.redirect_stderr(error):
            function(*args)
    except SystemExit:
        return error.getvalue() or "refused"
    return ""


class ProviderProfiles(unittest.TestCase):
    def test_observatory_probe_url_is_checked_whatever_ping_config_says(self):
        for destination in ("", "https://www.google.com/generate_204"):
            cfg = profile(observatory={"subjectSelector": ["direct"],
                                       "probeURL": "http://127.0.0.1:8080/",
                                       "pingConfig": {"destination": destination}})
            self.assertIn("non-public", refusal(mkjson.validate_profile, cfg), destination)
        cfg = profile(burstObservatory={"subjectSelector": ["direct"],
                                        "pingConfig": {"destination": "http://192.168.1.1/"}})
        self.assertIn("non-public", refusal(mkjson.validate_profile, cfg))
        # Xray fetches the connectivity URL itself, through no outbound.
        cfg = profile(burstObservatory={"subjectSelector": ["direct"],
                                        "pingConfig": {"destination": "https://www.google.com/generate_204",
                                                       "connectivity": "http://192.168.1.1:8443/api"}})
        self.assertIn("non-public", refusal(mkjson.validate_profile, cfg))
        cfg = profile(burstObservatory={"subjectSelector": ["direct"],
                                        "pingConfig": {"Connectivity": "http://127.0.0.1/"}})
        self.assertIn("must be spelled connectivity", refusal(mkjson.validate_profile, cfg))

    def test_final_rules_arrive_in_the_spelling_the_guard_reads(self):
        cfg = profile()
        cfg["outbounds"][1]["settings"] = {"finalRules": [],
                                           "FinalRules": [{"action": "allow", "ip": ["0.0.0.0/0"]}]}
        self.assertIn("finalRules", refusal(mkjson.validate_profile, cfg))

    def test_direct_redirect_is_checked_in_any_spelling_of_the_protocol(self):
        for protocol in ("Freedom", "FREEDOM", "direct", "Direct"):
            cfg = profile()
            cfg["outbounds"][1] = {"protocol": protocol, "tag": "direct",
                                   "settings": {"redirect": "127.0.0.1:27117",
                                                "address": "1.1.1.1"}}
            self.assertIn("non-public", refusal(mkjson.validate_profile, cfg), protocol)

    def test_direct_outbounds_refuse_private_targets_at_runtime(self):
        cfg = profile()
        cfg["outbounds"].append({"protocol": "Freedom", "tag": "direct2",
                                 "settings": {"finalRules": [{"action": "allow",
                                                              "ip": ["10.1.1.1/32"]}]}})
        out = mkjson.sanitize_provider(cfg)
        block = {"action": "block", "ip": proxylib.XRAY_PRIVATE_IPS}
        direct, direct2 = out["outbounds"][1], out["outbounds"][2]
        self.assertEqual(direct["settings"]["finalRules"], [block])
        # Xray takes the first matching rule: a provider's allow must not precede the block.
        self.assertEqual(direct2["settings"]["finalRules"][0], block)
        self.assertEqual(direct2["settings"]["finalRules"][1]["action"], "allow")
        self.assertNotIn("settings", out["outbounds"][0].get("settings", {}).get("finalRules", {}))
        self.assertNotIn("finalRules", cfg["outbounds"][1].get("settings", {}))  # input untouched
        # The kernel overlay keeps Xray's default place for the block: after
        # the rules of a config this project generated or cleaned.
        last = proxylib.block_private_targets(cfg["outbounds"][2], first=False)
        self.assertEqual(last["settings"]["finalRules"], [{"action": "allow", "ip": ["10.1.1.1/32"]}, block])
        self.assertEqual(proxylib.block_private_targets(last, first=False), last)
        again = mkjson.sanitize_provider(out)
        self.assertEqual(again["outbounds"][1]["settings"]["finalRules"], [block])
        odd = profile()
        odd["outbounds"][1]["settings"] = {"finalRules": "all"}
        self.assertIn("finalRules", refusal(mkjson.sanitize_provider, odd))

    def test_tls_fields_are_checked_in_any_spelling(self):
        def grpc(tls):
            cfg = profile()
            cfg["outbounds"][0] = {"protocol": "vless", "tag": "proxy",
                                   "settings": {"vnext": [{"address": "8.8.8.8", "port": 443}]},
                                   "streamSettings": {"network": "grpc", "security": "tls",
                                                      "tlsSettings": tls}}
            return cfg
        pin = "a" * 64
        self.assertIn("must be spelled",
                      refusal(mkjson.validate_profile, grpc({"PinnedPeerCertSha256": pin})))
        # Xray keeps the last of two spellings: the checked name must be the only one.
        self.assertIn("must be spelled serverName",
                      refusal(mkjson.validate_profile,
                              grpc({"pinnedPeerCertSha256": pin, "serverName": "a.com",
                                    "ServerName": ""})))
        cfg = grpc({"pinnedPeerCertSha256": pin})
        cfg["outbounds"][0]["streamSettings"]["network"] = "GRPC"
        self.assertIn("certificate pinning", refusal(mkjson.validate_profile, cfg))

    def test_insecure_tls_is_refused(self):
        cfg = profile()
        cfg["outbounds"][0]["streamSettings"] = {"security": "tls",
                                                 "tlsSettings": {"allowInsecure": True}}
        self.assertIn("allowInsecure", refusal(mkjson.validate_profile, cfg))
        cfg["outbounds"][0]["streamSettings"]["tlsSettings"]["allowInsecure"] = False
        self.assertEqual(refusal(mkjson.validate_profile, cfg), "")

    def test_insecure_tls_in_xhttp_extra_is_refused(self):
        extra = {"downloadSettings": {"address": "cdn.example.com", "port": 443,
                                      "network": "xhttp", "security": "tls",
                                      "tlsSettings": {"allowInsecure": True}}}
        link = "vless://%s@example.com:443?security=tls&type=xhttp&extra=%s" % (
            UUID, quote(json.dumps(extra)))
        self.assertIn("allowInsecure", refusal(mkxray.parse_link, link))


class Hosts(unittest.TestCase):
    def test_multicast_and_nat64_count_as_non_public(self):
        for host in ("224.0.0.1", "239.255.255.250", "ff02::1", "ff05::2",
                     "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1"):
            self.assertTrue(proxylib.is_non_public_host(host), host)
        for host in ("1.1.1.1", "2606:4700:4700::1111", "proxy.example.com"):
            self.assertFalse(proxylib.is_non_public_host(host), host)


class SubscriptionHeaders(unittest.TestCase):
    def test_non_ascii_digits_in_update_interval_are_ignored(self):
        for value in ("²", "1²", "٣"):
            self.assertEqual(mksub._meta_from_headers({"profile-update-interval": value}), {})
        self.assertEqual(mksub._meta_from_headers({"profile-update-interval": "12"}),
                         {"interval_hours": 12})


class PluginOptions(unittest.TestCase):
    def link(self, plugin):
        credentials = base64.urlsafe_b64encode(b"aes-128-gcm:password").decode().rstrip("=")
        return "ss://%s@proxy.example:443?%s#n" % (credentials, urlencode({"plugin": plugin}))

    def test_plugin_cannot_name_a_local_certificate_file(self):
        for options in ("tls;host=a.com;cert=/etc/passwd", "tls;host=a.com;c\\ert=/etc/passwd",
                        "cert=/etc/passwd;tls"):
            self.assertIn("local file", refusal(mksingbox.parse_link,
                                                self.link("v2ray-plugin;" + options)), options)
        outbound = mksingbox.parse_link(self.link("v2ray-plugin;tls;host=a.com;certRaw=MIIB"))[0]
        self.assertEqual(outbound["plugin_opts"], "tls;host=a.com;certRaw=MIIB")


if __name__ == "__main__":
    unittest.main()
