#!/bin/sh
# LAN route diagnostics for a UniFi gateway. Read-only: it changes no setting,
# rule or route. Run as root with LAN route on:
#   sh lan-route-diag.sh [PC-IP]
# With a PC address it also watches 30 s of that PC's traffic; browse or run a
# speed test on the PC while it does.
PC="${1:-}"
URL="https://speed.cloudflare.com/__down?bytes=10000000"
say() { printf '\n== %s\n' "$*"; }

say "system"
uname -r
# The UniFi client's table that sends LAN traffic into the pair.
TABLE="$(ip route show table all 2>/dev/null | awk '
    $1 == "default" && / dev pu-lr0 / { for (i = 1; i < NF; i++) if ($i == "table") { print $(i + 1); exit } }')"
[ -n "$TABLE" ] || { echo "LAN route is not active: turn it on in 'proxy' (9. Change WireGuard settings, 5. LAN route)"; exit 1; }
echo "lan route: on via table $TABLE"
ip route show table "$TABLE"

say "offloads (pair, then LAN)"
LANDEV=br0
[ -z "$PC" ] || LANDEV="$(ip route get "$PC" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p')"
for d in pu-lr0 "$LANDEV"; do
    printf '%s: ' "$d"; ethtool -k "$d" 2>/dev/null \
        | awk -F': ' '/^(tx-checksumming|tcp-segmentation-offload|generic-segmentation-offload|generic-receive-offload):/ { printf "%s=%s ", $1, $2 } END { print "" }'
done
printf 'pu-lr1: '; ip netns exec proxy-unifi ethtool -k pu-lr1 2>/dev/null \
    | awk -F': ' '/^(tx-checksumming|tcp-segmentation-offload|generic-segmentation-offload):/ { printf "%s=%s ", $1, $2 } END { print "" }'
say "fast-path / offload modules"
lsmod 2>/dev/null | awk 'NR > 1 && tolower($1) ~ /sfe|ecm|nss|flow|hnat|ppe|fastpath|offload/ { print $1 }'

say "gateway's own downloads, 10 MB each (Mbit/s)"
MARK="$(ip rule show | awk -v t="$TABLE" '$NF == t && /fwmark/ { for (i = 1; i <= NF; i++) if ($i == "fwmark") { split($(i + 1), a, "/"); print a[1]; exit } }')"
# An error page must not pass for a speed.
mbit() { awk '$1 == 200 { printf "%.0f\n", $2 * 8 / 1e6; next } { print "FAILED: HTTP " $1 }'; }
printf 'WAN directly:       '; curl -q -4so /dev/null --noproxy '*' --max-time 30 -w '%{http_code} %{speed_download}\n' "$URL" | mbit
printf 'WireGuard (wgclt):  '; curl -q -4so /dev/null --noproxy '*' --max-time 30 -w '%{http_code} %{speed_download}\n' \
    --interface "$(ip route show table "$TABLE" | awk '/^default dev/ { print $3; exit }')" "$URL" | mbit
printf 'LAN route pair:     '; [ -n "$MARK" ] || MARK="none"; python3 - "$URL" "$MARK" <<'PY'
import socket, ssl, sys, time, urllib.parse
url = urllib.parse.urlsplit(sys.argv[1])
deadline = time.time() + 30   # the whole download, like curl's --max-time
try:
    raw = socket.socket(); raw.setsockopt(socket.SOL_SOCKET, 36, int(sys.argv[2], 16)); raw.settimeout(30)  # SO_MARK
    raw.connect((url.hostname, url.port or 443))
    s = ssl.create_default_context().wrap_socket(raw, server_hostname=url.hostname)
    s.sendall(("GET %s?%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (url.path, url.query, url.netloc)).encode())
    start, total, head = time.time(), 0, b""
    while True:
        if time.time() > deadline:
            raise TimeoutError("over 30 s")
        s.settimeout(max(0.1, deadline - time.time()))
        chunk = s.recv(65536)
        if not chunk:
            break
        total += len(chunk)
        head = head or chunk
    code = (head.split(b" ", 2) + [b"", b""])[1].decode("ascii", "replace")
    if code != "200":
        raise ValueError("HTTP %s" % (code or "no response"))
    print("%.0f" % (total * 8 / 1e6 / (time.time() - start)))
except (OSError, ValueError) as error:
    print("FAILED: %s" % error)
PY

[ -n "$PC" ] || { echo; echo "(pass the PC's IP address to also watch its traffic)"; exit 0; }
W="$(mktemp -d)" || exit 1
trap 'rm -rf "$W"' EXIT
snap() {
    iptables -L FORWARD -v -x -n | awk '/pu-lr0/ && $3 == "DROP" { d += $1 } END { printf "pair drops %d; ", d }'
    nstat -az TcpRetransSegs TcpExtTCPTimeouts 2>/dev/null | awk 'NR > 1 { printf "%s %s; ", $1, $2 }'; echo
}
say "watching $PC for 30 s: browse or run a speed test on the PC NOW"
snap > "$W"/lrd.before
sizes() { timeout 30 tcpdump -ni "$1" -Q "$2" -q "dst host $PC and not port 53" 2>/dev/null \
    | awk '{ n++; l = $NF + 0; if (l > m) m = l } END { printf "%d packets, largest %d bytes\n", n, m }'; }
sizes pu-lr0 in > "$W"/lrd.in & sizes "$LANDEV" out > "$W"/lrd.out &
timeout 30 tcpdump -nvi "$LANDEV" -c 12 "host $PC and tcp[tcpflags] & tcp-syn != 0" 2>/dev/null \
    | grep -oE '[0-9.]+ > [0-9.]+|mss [0-9]+' | paste - - > "$W"/lrd.syn
wait
snap > "$W"/lrd.after
echo "to the PC from the pair (pu-lr0 in):  $(cat "$W"/lrd.in)"
echo "to the PC on the LAN ($LANDEV out):      $(cat "$W"/lrd.out)"
echo "connection setups (address > address, MSS):"; sed 's/^/  /' "$W"/lrd.syn
echo "before: $(cat "$W"/lrd.before)"; echo "after:  $(cat "$W"/lrd.after)"
