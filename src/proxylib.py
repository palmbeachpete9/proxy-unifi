#!/usr/bin/env python3
"""
proxylib.py - shared parsing utilities for proxy-unifi's config generators.

The two share-link generators parse the same family of proxy URIs into an engine-specific
outbound; only the generic plumbing (URL splitting, host/port validation,
base64, query helpers, secret-file loading, Shadowsocks credentials, and error
handling) is shared here instead of being copy-pasted into each.
mkawg.py also reuses the strict host validator for AmneziaWG peer endpoints,
and both catalog UIs share the terminal display-width helpers.

It is imported, never run directly. Each helper runs from the installed `bin/`
directory, which Python places on sys.path[0], so the sibling proxylib.py is
importable with no packaging.

Stdlib only (Python 3.9+).
"""

import base64
import copy
import ipaddress
import json
import os
import re
import socket
import sys
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit

_B64_ALPHABET = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=")

SS2022_KEY_BYTES = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}
SS2022_MAX_KEYS = 16
SINGBOX_SS_PLUGINS = ("obfs-local", "simple-obfs", "v2ray-plugin")
# Pre-2022 Shadowsocks ciphers each core runs, by their canonical names. Stream
# ciphers (cfb, ctr, rc4-md5, chacha20-ietf) and "none" are not offered: without
# integrity an active attacker can redirect and read the traffic.
XRAY_SS_CIPHERS = ("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
                   "xchacha20-ietf-poly1305")
SINGBOX_SS_CIPHERS = XRAY_SS_CIPHERS + ("aes-192-gcm",)
# Xray also accepts these short spellings; sing-box knows only the long names.
SS_CIPHER_ALIASES = {"chacha20-poly1305": "chacha20-ietf-poly1305",
                     "xchacha20-poly1305": "xchacha20-ietf-poly1305"}


_CONTROL_CHARS = re.compile("[\x00-\x1f\x7f]")
_UNSAFE_TEXT = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")

# Provider JSON may not name local files, devices or sockets (Xray profiles and
# share-link JSON options alike).
LOCAL_PATH_FIELDS = {"certificateFile", "keyFile", "masterKeyLog", "socketPath",
                     "unixSocket", "unixSocketPath"}
PATHLIKE_KEY = re.compile(
    r"(?:File|FilePath|SocketPath|KeyLog)$|(?:^|_)(?:file|file_path|socket_path|key_log)$")

# Xray matches JSON field names case-insensitively, with Unicode folding (the
# long s "ſ" counts as "s"). Every field the validators read or strip must
# arrive spelled exactly as they read it, or a copy spelled differently
# ("Inbounds", "inboundſ", "Redirect") would reach the core unchecked.
CHECKED_FIELDS = {}
for _name in ("log", "api", "dns", "routing", "policy", "inbounds", "outbounds", "transport",
              "stats", "reverse", "fakedns", "metrics", "observatory", "burstObservatory",
              "geodata", "settings", "streamSettings", "tlsSettings", "sockopt", "mux",
              "proxySettings", "dialerProxy", "vnext", "servers", "peers", "users", "accounts",
              "address", "server", "port", "server_port", "endpoint", "redirect", "protocol",
              "tag", "rules", "balancers", "selector", "subjectSelector", "fallbackTag",
              "balancerTag", "outboundTag", "inboundTag", "webhook", "strategy", "probeURL",
              "probeUrl",
              "pingConfig", "destination", "interval", "timeout", "sampling", "probeInterval",
              "hosts", "sniffing", "network", "source", "sourceIP", "sourcePort", "localIP",
              "localPort", "user", "type", "remarks",
              "dnsLog", "access", "error", "loglevel", "downloadSettings", "unixSettings",
              "dsSettings", "certificateFile", "keyFile", "masterKeyLog", "socketPath",
              "unixSocket", "unixSocketPath", "pinnedPeerCertSha256", "serverName",
              "allowInsecure", "finalRules", "connectivity"):
    CHECKED_FIELDS.setdefault(_name.casefold(), set()).add(_name)


def has_control_chars(value):
    return bool(_CONTROL_CHARS.search(value))


def check_field_spelling(path, key, folded):
    """Die unless a field the validators read arrives spelled exactly as they
    read it, and only once (folded collects this object's spellings). Header
    names, DNS host aliases and routing attribute names are data, not core
    fields: a header called "Address" is not an address."""
    if path.rsplit(".", 1)[-1] in ("headers", "hosts", "attrs"):
        return
    spellings = CHECKED_FIELDS.get(key.casefold())
    if not spellings:
        return
    if key not in spellings:
        die("%s.%s must be spelled %s" % (path, key, " or ".join(sorted(spellings))))
    # Two spellings of one field ("probeURL" and "probeUrl"): we would
    # check one, the core would use the other.
    if key.casefold() in folded:
        die("%s has both %s and %s" % (path, folded[key.casefold()], key))
    folded[key.casefold()] = key


def die(msg):
    """Print 'PROG: error: MSG' to stderr and exit 2. PROG is derived from the
    invoked script name so each generator keeps its own identity in errors."""
    prog = os.path.basename(sys.argv[0]) or "proxy-unifi"
    if prog.endswith(".py"):
        prog = prog[:-3]
    # Messages quote provider text: escape controls, so none reach the terminal.
    msg = _UNSAFE_TEXT.sub(lambda m: "\\x%02x" % ord(m.group()) if ord(m.group()) < 0x100
                           else "\\u%04x" % ord(m.group()), str(msg))
    sys.stderr.write("%s: error: %s\n" % (prog, msg))
    sys.exit(2)


def b64_pad(s):
    return s + "=" * (-len(s) % 4)


def b64decode_any(s, errors="strict"):
    """Decode url-safe or standard base64, with or without padding; None on failure."""
    s = "".join(s.split())
    if any(ch not in _B64_ALPHABET for ch in s):
        return None
    try:
        # altchars accepts URL-safe (-_) and standard (+/) alphabets in one
        # strict decoder pass.
        return base64.b64decode(b64_pad(s), altchars=b"-_", validate=True).decode("utf-8", errors)
    except Exception:
        return None


def flat_query(u):
    """Parse a URI query without silently resolving duplicate parameters.

    Xray's share-link proposal explicitly forbids duplicate fields. Choosing the
    first or last value would let different clients interpret a security or
    transport option differently, so reject duplicates here for both engines.
    """
    out = {}
    try:
        pairs = parse_qsl(u.query, keep_blank_values=True, strict_parsing=False)
    except ValueError:
        die("malformed query string in link")
    for key, value in pairs:
        if key in out:
            die("duplicate query parameter '%s'" % key)
        # A decoded newline in an SNI, Host or plugin option would reach the
        # generated config and the wire.
        if has_control_chars(key + value):
            die("query parameter '%s' contains control characters" % key)
        out[key] = value
    return out


def reject_unknown_query(q, allowed):
    """Reject semantic fields the generator does not understand.

    Silently dropping a new share-link field can produce a valid-looking config
    with different security/transport behavior. Callers provide a protocol-
    specific allowlist after parsing all documented aliases.
    """
    unknown = sorted(k for k in q if k not in allowed)
    if unknown:
        die("unsupported query parameter(s): %s" % ", ".join(unknown))


def bool_option(value, label):
    """True/False for 1/true/yes or 0/false/no, None when empty, else die."""
    if value in (None, ""):
        return None
    lowered = str(value).lower()
    if lowered in ("1", "true", "yes"):
        return True
    if lowered in ("0", "false", "no"):
        return False
    die("%s must be true/false or 1/0" % label)


def qg(q, *names, default=""):
    """Value of one alias, rejecting conflicting non-empty aliases."""
    values = [(n, q[n]) for n in names if q.get(n, "") != ""]
    if len({value for _name, value in values}) > 1:
        die("conflicting query aliases: %s" % ", ".join(name for name, _ in values))
    if values:
        return values[0][1]
    return default


def safe_urlsplit(link):
    """urlsplit that dies cleanly instead of raising on a malformed URL
    (e.g. an unterminated bracketed IPv6 host)."""
    try:
        return urlsplit(link)
    except ValueError:
        die("malformed link (could not parse URL)")


def host_port(u):
    """(hostname, port) from a urlsplit result. urlsplit raises ValueError for a
    non-numeric/out-of-range port instead of returning None, so catch it and die
    cleanly rather than letting a traceback escape."""
    try:
        return u.hostname, u.port
    except ValueError:
        die("invalid port in link (must be 1-65535)")


def split_port_list(u):
    """A Hysteria2 authority may list ports for port hopping, as in
    'host:443,20000-30000'. Returns (u without them, the list) or (u, '')."""
    head, at, hostport = u.netloc.rpartition("@")
    host, colon, ports = hostport.rpartition(":")
    if colon and ("," in ports or "-" in ports) and not ports.endswith("]"):
        return u._replace(netloc=head + at + host), ports
    return u, ""


def safe_port(value):
    """Parse a port string/int into 1..65535, dying cleanly on anything else."""
    try:
        p = int(value)
    except (TypeError, ValueError, OverflowError):     # OverflowError: JSON 1e309 is infinity
        die("invalid port in link (must be a number 1-65535)")
    if not (0 < p < 65536):
        die("port out of range in link (1-65535)")
    return p


# Host chars allowed without further IDNA processing: letters/digits/.-_:[] and %
# (for zone ids). Control bytes, ESC/OSC, whitespace, and a leading '-' are rejected
# so a hostile server address can't inject terminal sequences or look like a CLI flag.
_HOST_OK = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:%")


def valid_host(host):
    """Return host if it is a safe IP literal or hostname, else die. Always rejects
    control/whitespace/non-printable characters and a leading hyphen; non-ASCII is
    allowed only if it is a real IDNA-encodable domain name."""
    if not host:
        die("link is missing a server host")
    # Legacy base64 Shadowsocks links may retain brackets around an IPv6
    # literal; urlsplit().hostname removes them for normal URI forms.
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        die("link is missing a server host")
    if len(host) > 255:
        die("server host is too long")
    if host[0] == "-":
        die("invalid server host (starts with '-')")
    has_nonascii = False
    for ch in host:
        o = ord(ch)
        if o < 0x20 or o == 0x7f or ch in " \t\r\n":
            die("invalid server host (control/whitespace characters)")
        if o > 0x7f:
            has_nonascii = True
        elif ch not in _HOST_OK:
            die("invalid server host (unsafe characters)")
    # Accept IP literals (including an IPv6 zone id) before domain validation.
    ip_candidate = host.split("%", 1)[0]
    try:
        ipaddress.ip_address(ip_candidate)
        return host
    except ValueError:
        pass

    try:
        ascii_host = host.encode("idna").decode("ascii") if has_nonascii else host
    except Exception:
        die("invalid server host (not a valid domain name)")
    core = ascii_host[:-1] if ascii_host.endswith(".") else ascii_host
    labels = core.split(".")
    if not core or any(not x or len(x) > 63 or x[0] == "-" or x[-1] == "-"
                       or any(not (ch.isalnum() or ch == "-") for ch in x)
                       for x in labels):
        die("invalid server host (malformed domain name)")
    return ascii_host


def _legacy_ipv4(host):
    """The IPv4Address a historical numeric spelling (2130706433, 0x7f.1, 0177.0.0.1)
    means to the gateway's resolver, which reads it like inet_aton; else None."""
    value = host.rstrip(".")
    if not value or not all(ch.isalnum() or ch == "." for ch in value):
        return None
    try:
        return ipaddress.IPv4Address(socket.inet_aton(value))
    except (OSError, ValueError):
        return None


def is_non_public_host(host):
    low = host.rstrip(".").lower()
    if low == "localhost" or low in ("metadata.google.internal", "metadata.aws.internal") \
            or low.endswith((".localhost", ".local", ".internal", ".lan", ".home.arpa")):
        return True
    candidate = host.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        address = _legacy_ipv4(candidate)
    # is_global still counts multicast and NAT64 (which can map to any IPv4
    # address, 127.0.0.1 included) as public.
    return address is not None and (not address.is_global or address.is_multicast
                                     or any(address in net for net in _NAT64))


_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))

# Xray's own list (common/geodata: GetPrivateIPMatcher). Since v26.7.11 its
# direct (freedom) outbound blocks these targets for traffic from WireGuard
# inbounds only, so for everything else (observatory probes, redirects, a
# kernel-ingress dokodemo inbound) proxy-unifi adds the block to the outbound.
XRAY_PRIVATE_IPS = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
                    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
                    "224.0.0.0/3", "::/127", "fc00::/7", "fe80::/10", "ff00::/8"]
XRAY_DIRECT_PROTOCOLS = ("freedom", "direct")   # Xray reads protocol names in any case


def is_xray_direct(outbound):
    return str(outbound.get("protocol", "")).lower() in XRAY_DIRECT_PROTOCOLS


def block_private_targets(outbound, first=True):
    """A copy of a direct outbound whose final rules block private and loopback
    targets. Xray takes the first matching rule: for provider data the block
    comes first, so no allow of theirs precedes it. first=False puts it last,
    the place of Xray's own default for traffic from a WireGuard inbound, which
    the config's own rules override: the kernel overlay keeps that default for
    a config this project generated or already cleaned."""
    guarded = copy.deepcopy(outbound)
    settings = guarded.setdefault("settings", {})
    rules = settings.get("finalRules") if isinstance(settings, dict) else None
    if not isinstance(settings, dict) or not isinstance(rules or [], list):
        raise ValueError("unexpected direct outbound settings")
    block = {"action": "block", "ip": list(XRAY_PRIVATE_IPS)}
    rules = list(rules or [])
    if first:
        rules = [block] + [rule for rule in rules if rule != block]
    elif not rules or rules[-1] != block:
        rules.append(block)
    settings["finalRules"] = rules
    return guarded


def reject_insecure_tls(path, key, value):
    if key == "allowInsecure" and value:
        die("%s.allowInsecure asks to skip certificate verification; not allowed" % path)


def validate_xhttp_download_settings(value):
    address = value.get("address")
    if address not in (None, ""):
        host = valid_host(str(address))
        if is_non_public_host(host):
            die("XHTTP downloadSettings targets a non-public address")
    if value.get("port") not in (None, "", 0, "0"):
        safe_port(value["port"])


def nested_too_deep(value, maximum, depth=0):
    """Return early when a JSON-like dict/list exceeds the nesting limit."""
    if depth > maximum:
        return True
    if isinstance(value, dict):
        children = value.values()
    elif isinstance(value, list):
        children = value
    else:
        return False
    for child in children:
        if nested_too_deep(child, maximum, depth + 1):
            return True
    return False


def xray_outbound_servers(ob):
    """Return validated-looking (host, port) pairs from common Xray outbounds.

    This is structural extraction only; the real core remains authoritative for
    protocol validation. It covers vnext (VLESS/VMess) and servers
    (Trojan/Shadowsocks/SOCKS/HTTP) without assuming the first member is valid.
    """
    if not isinstance(ob, dict):
        return []
    settings = ob.get("settings")
    if not isinstance(settings, dict):
        return []
    result = []
    for key in ("vnext", "servers"):
        values = settings.get(key)
        if not isinstance(values, list):
            continue
        for value in values:
            if not isinstance(value, dict):
                continue
            host = value.get("address", value.get("server"))
            port = value.get("port", value.get("server_port"))
            if host not in (None, ""):
                result.append((str(host), port))
    # Current HTTP/SOCKS and several newer outbound schemas use a direct
    # settings.address/settings.server pair rather than an array.
    for key in ("address", "server"):
        host = settings.get(key)
        if isinstance(host, str) and host:
            result.append((host, settings.get("port", settings.get("server_port"))))
    # WireGuard-style peers carry their dial target as endpoint=host:port.
    peers = settings.get("peers")
    if isinstance(peers, list):
        for peer in peers:
            endpoint = peer.get("endpoint") if isinstance(peer, dict) else None
            if not isinstance(endpoint, str) or not endpoint:
                continue
            try:
                parsed = urlsplit("//" + endpoint)
                host, port = parsed.hostname, parsed.port
            except ValueError:
                host, port = endpoint, None
            if host:
                result.append((host, port))
    # A few outbound implementations use top-level server/server_port fields.
    if ob.get("server") not in (None, ""):
        result.append((str(ob["server"]), ob.get("server_port", ob.get("port"))))
    return result


def shadowsocks_method_password(parsed):
    """Extract SS method/password without validating the destination.

    This non-exiting form is shared with subscription classification, where one
    malformed provider row must be marked unsupported instead of terminating
    the entire catalog parse.
    """
    method = password = None
    if parsed.username is not None:
        if parsed.password is not None:
            method, password = unquote(parsed.username), unquote(parsed.password)
        else:
            decoded = b64decode_any(parsed.username)
            if decoded and ":" in decoded:
                method, password = decoded.split(":", 1)
    if method is None:
        decoded = b64decode_any(parsed.netloc)
        if decoded and "@" in decoded and ":" in decoded:
            credentials = decoded.rsplit("@", 1)[0]
            method, password = credentials.split(":", 1)
    # Cores match cipher names case-sensitively (sing-box in lower case only).
    # SS2022 names stay as written: they must already be exact.
    if method is not None and not method.lower().startswith("2022-"):
        method = SS_CIPHER_ALIASES.get(method.lower(), method.lower())
    return method, password


def shadowsocks_query_error(parsed):
    """Why a Shadowsocks link's options cannot be honored, or ""."""
    if any(key == "prefix" for key, _value in parse_qsl(parsed.query, keep_blank_values=True)):
        return "Outline's salt prefix ('prefix') is not supported"
    return ""


def shadowsocks_2022_key_info(method, password, allow_xray_compat=True):
    """Return (is_ss2022, error, needs_xray_compat) without exposing keys.

    SS2022 uses one fixed-length base64 PSK, or a colon-separated identity chain
    for an AES single-port multi-user server and optional relays. Xray historically
    also accepts 32-byte keys with the AES-128 method; preserve that existing
    behavior only when the caller explicitly allows the compatibility path.
    """
    lowered = method.lower() if isinstance(method, str) else ""
    if lowered not in SS2022_KEY_BYTES:
        if lowered.startswith("2022-"):
            return True, "unsupported SS2022 method", False
        return False, "", False
    if method != lowered:
        return True, "SS2022 method must use its exact lowercase name", False
    if not isinstance(password, str) or not password or len(password) > 1024:
        return True, "SS2022 key is empty or too long", False
    parts = password.split(":")
    if len(parts) > SS2022_MAX_KEYS or any(not part for part in parts):
        return True, "SS2022 key must contain 1-%d colon-delimited PSKs" \
            % SS2022_MAX_KEYS, False
    if len(parts) > 1 and method == "2022-blake3-chacha20-poly1305":
        return True, "SS2022 multi-user keys require an AES-GCM method", False
    expected = SS2022_KEY_BYTES[method]
    compatibility = False
    for number, encoded in enumerate(parts, 1):
        try:
            # SS2022 PSKs use standard base64. Accept omitted trailing padding,
            # but not whitespace or the URL-safe alphabet inside the decoded
            # SIP002 credential.
            if any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
                   for ch in encoded):
                raise ValueError()
            raw = base64.b64decode(b64_pad(encoded), validate=True)
        except Exception:
            return True, "SS2022 key #%d is not valid base64" % number, False
        if len(raw) == expected:
            continue
        if method == "2022-blake3-aes-128-gcm" and len(raw) == 32 \
                and allow_xray_compat:
            compatibility = True
            continue
        return True, "SS2022 key #%d must decode to %d bytes" % (number, expected), False
    return True, "", compatibility


def shadowsocks_engine(method, password, plugin=""):
    """Return (engine, reason, variant) for one parsed Shadowsocks link."""
    is_2022, error, compatibility = shadowsocks_2022_key_info(
        method, password, allow_xray_compat=True)
    variant = "2022" if is_2022 else ""
    if error:
        return "", error, variant
    if plugin and plugin not in SINGBOX_SS_PLUGINS:
        return "", "unsupported SIP003 plugin", variant
    if is_2022:
        if compatibility:
            if plugin:
                return "", "32-byte AES-128 compatibility keys cannot use a SIP003 plugin", variant
            return "xray", "Xray 32-byte AES-128 compatibility key", variant
        return "singbox", "", variant
    if not plugin and method in XRAY_SS_CIPHERS:
        return "xray", "", variant
    if method in SINGBOX_SS_CIPHERS:
        return "singbox", "", variant
    return "", "Shadowsocks cipher %s is not supported (use an AEAD cipher such as " \
        "aes-256-gcm)" % str(method)[:40], variant


def shadowsocks_credentials(link):
    """Return (split URL, method, password, host, port) for SIP002 or legacy SS."""
    parsed = safe_urlsplit(link)
    host, port = host_port(parsed)
    method, password = shadowsocks_method_password(parsed)
    if parsed.username is None and (not host or not port):
        decoded = b64decode_any(parsed.netloc)
        if decoded and "@" in decoded and ":" in decoded:
            credentials, hostport = decoded.rsplit("@", 1)
            if method is None:
                method, password = credentials.split(":", 1)
            try:
                if hostport.startswith("[") and "]:" in hostport:
                    host, port = hostport[1:].rsplit("]:", 1)
                else:
                    host, port = hostport.rsplit(":", 1)
            except ValueError:
                die("could not parse shadowsocks server host/port")
    if not method or not password or not host or not port:
        die("could not parse shadowsocks link")
    if shadowsocks_query_error(parsed):
        die(shadowsocks_query_error(parsed))
    is_2022, error, _compatibility = shadowsocks_2022_key_info(
        method, password, allow_xray_compat=True)
    if is_2022 and error:
        die(error)
    if is_2022:
        # Providers occasionally omit trailing key padding inside the SIP002
        # credential. The bytes are unambiguous, but current cores expect the
        # canonical padded spelling in their JSON configuration.
        password = ":".join(
            base64.b64encode(base64.b64decode(b64_pad(part), validate=True)).decode("ascii")
            for part in password.split(":"))
    return parsed, method, password, valid_host(host), safe_port(port)


def read_text_file(path, label):
    """A small text file's stripped content, or die."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except Exception as e:
        die("could not read %s: %s" % (label, e))


def add_secret_file_arguments(parser):
    parser.add_argument("--link-file", default="", help="read the proxy link from a file")
    parser.add_argument("--secret-key-file", default="",
                        help="read the WireGuard private key from a file")
    parser.add_argument("--peer-pubkey-file", default="",
                        help="read the peer public key from a file")


def load_generator_inputs(args):
    """Load the secret fields from their files (when given), and require a link."""
    for attr, label in (("link", "--link-file"), ("secret_key", "--secret-key-file"),
                        ("peer_pubkey", "--peer-pubkey-file")):
        path = getattr(args, attr + "_file", "")
        if path:
            setattr(args, attr, read_text_file(path, label))
    if not args.link:
        die("no link provided (use --link or --link-file)")


def handle_common_generator_modes(args, parse_link, build_test_config):
    """Handle shared print-server/test-config modes and bridge prerequisites."""
    if args.print_server:
        _, host, port = parse_link(args.link)
        sys.stdout.write("%s\t%s\n" % (host, port))
        return True
    if args.socks_port:
        json.dump(build_test_config(args), sys.stdout, indent=2)
        sys.stdout.write("\n")
        return True
    if not args.secret_key or not args.peer_pubkey or not args.port:
        die("--port, --secret-key and --peer-pubkey are required to build the bridge config")
    return False


def dispatch_subcommand(parser):
    args = parser.parse_args()
    if not getattr(args, "fn", None):
        parser.print_help()
        sys.exit(2)
    args.fn(args)


def display_width(ch):
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me", "Cf"):
        return 0
    o = ord(ch)
    if 0x1F000 <= o <= 0x1FAFF or 0x2600 <= o <= 0x27BF:
        return 2
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def terminal_emoji_fallback(value):
    """Avoid mojibake in terminals that cannot render 4-byte UTF-8 emoji.

    UniFi/web SSH terminals commonly render BMP Unicode correctly (Cyrillic,
    arrows, hourglass, star) but corrupt supplementary-plane symbols such as
    regional-indicator flags and newer Wi-Fi emoji. Keep stored labels intact;
    this is display-only and opt-in via PROXY_UNIFI_TERMINAL_SAFE_EMOJI=1.
    """
    out = []
    i = 0
    while i < len(value):
        ch = value[i]
        code = ord(ch)
        if 0x1F1E6 <= code <= 0x1F1FF and i + 1 < len(value):
            nxt = value[i + 1]
            ncode = ord(nxt)
            if 0x1F1E6 <= ncode <= 0x1F1FF:
                country = chr(ord("A") + code - 0x1F1E6) \
                    + chr(ord("A") + ncode - 0x1F1E6)
                out.append("[%s] " % country)
                i += 2
                continue
        if ch in ("\U0001f6dc", "\U0001f4f6"):
            out.append("Wi-Fi ")
        elif code > 0xFFFF:
            out.append("")
        else:
            out.append(ch)
        i += 1
    return "".join(out)
