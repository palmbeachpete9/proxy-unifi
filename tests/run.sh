#!/bin/sh
# shellcheck disable=SC2015  # cmd && ok || bad is intentional; ok()/bad() never fail.
# tests/run.sh - repeatable test suite for proxy-unifi (D28).
#
# Runs three tiers:
#   1. static  - shellcheck + dash -n + python compile on all sources (always).
#   2. parsers - generator/sub/json parsing + fuzz (always; pure Python, no network).
#   3. engine  - real xray-core / sing-box / optional AWG-core validation, and a
#                sandboxed CLI lifecycle (only if the binaries are available; the
#                harness downloads them to a cache the first time when --download).
#
# Usage:
#   tests/run.sh             # static + parser tests (+ engine tests if cached)
#   tests/run.sh --download  # also fetch xray/sing-box into tests/.cache first
#   PROXY_UNIFI_QUICK=1 tests/run.sh ...  # skip the slow end-to-end runs (CI on every push)
#
# Exit non-zero if any test fails. POSIX sh.
# NOTE: no 'set -e' — individual tests are expected to fail without aborting the run.
set -u

ROOT="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
SRC="$ROOT/src"
CACHE="$ROOT/tests/.cache"
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }
# py_case <name> [args...] runs the Python test program on stdin and reports one
# result. Its output (expected rejection messages, progress) is shown only on
# failure, so a passing run stays readable and a failing one keeps its traceback.
py_case() {
    _pc_name="$1"; shift
    if _pc_out="$(python3 - "$@" 2>&1)"; then ok "$_pc_name"
    else bad "$_pc_name"; printf '%s\n' "$_pc_out" | sed 's/^/       /'; fi
}
# A killed process stays a zombie until its parent reaps it; orphans go to PID 1,
# and some container inits never reap. kill -0 still succeeds on a zombie, which
# holds no resources, so only a live (non-zombie) process counts as surviving.
proc_alive() {
    # ps must show it running: kill -0 also succeeds on a zombie, which may be
    # reaped (and vanish from ps) between the two checks.
    case "$(ps -o stat= -p "$1" 2>/dev/null)" in ""|Z*) return 1 ;; esac
}
sha256_of() {
    if have sha256sum; then sha256sum "$1" | awk '{print $1}'
    else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# start_bulk_server <dir>: serve 64 MB per GET on a free loopback port and set
# _bulk_pid/_bulk_port. bench_lib <dir> writes the CLI's bench helper as a lib.
start_bulk_server() {
    cat > "$1/bulk.py" <<'BULK'
import http.server, os, sys
class Bulk(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        chunk, count = bytes(1 << 20), 64
        self.send_response(200)
        self.send_header("Content-Length", str(len(chunk) * count))
        self.end_headers()
        try:
            for _ in range(count):
                self.wfile.write(chunk)
        except OSError:
            pass
    def log_message(self, *args):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Bulk)
with open(sys.argv[1] + ".tmp", "w") as f: f.write(str(server.server_address[1]))
os.rename(sys.argv[1] + ".tmp", sys.argv[1])
server.serve_forever()
BULK
    python3 "$1/bulk.py" "$1/bulk.port" >/dev/null 2>&1 &
    _bulk_pid=$!; _i=0
    while [ ! -s "$1/bulk.port" ] && [ "$_i" -lt 100 ]; do
        _i=$((_i + 1)); sleep 0.05 2>/dev/null || sleep 1
    done
    _bulk_port="$(cat "$1/bulk.port" 2>/dev/null)"
}
bench_lib() {
    {
        # shellcheck disable=SC2016 # $1 belongs to the generated library.
        echo 'have() { command -v "$1" >/dev/null 2>&1; }'
        echo 'py() { python3 "$@"; }'
        sed -n '/^BENCH_STREAMS=/p; /^_bench_run() {/,/^}/p' "$SRC/proxy-unifi"
    } > "$1/bench-lib.sh"
}

# fn_src <function>...: print those functions from the CLI, one-liners included.
fn_src() {
    for _fn in "$@"; do
        awk -v name="$_fn" '
            !inside && index($0, name "() {") == 1 {
                print
                if ($0 !~ /}[[:space:]]*$/) inside = 1
                next
            }
            inside { print; if ($0 ~ /^}/) inside = 0 }
        ' "$SRC/proxy-unifi"
    done
}

# -------------------------------------------------------------------------
# tier 1: static analysis
# -------------------------------------------------------------------------
static_tests() {
    echo "== static =="
    if _settings_test="$(python3 "$ROOT/tests/test_settings.py" 2>&1)"; then
        ok "locked menu actions preserve current unrelated settings"
    else
        bad "locked menu actions preserve current unrelated settings"
        printf '%s\n' "$_settings_test"
    fi
    if _menu_guard_test="$(python3 "$ROOT/tests/test_menu_guards.py" 2>&1)"; then
        ok "menu answers apply to what was shown and menu scratch is cleaned up"
    else
        bad "menu answers apply to what was shown and menu scratch is cleaned up"
        printf '%s\n' "$_menu_guard_test"
    fi
    if _import_test="$(python3 "$ROOT/tests/test_import_snapshot.py" 2>&1)"; then
        ok "JSON imports validate and retain one bounded input snapshot"
    else
        bad "JSON imports validate and retain one bounded input snapshot"
        printf '%s\n' "$_import_test"
    fi
    if _ingress_order_test="$(python3 "$ROOT/tests/test_ingress_order.py" 2>&1)"; then
        ok "ingress guard repairs INPUT ordering and preserves foreign rules"
    else
        bad "ingress guard repairs INPUT ordering and preserves foreign rules"
        printf '%s\n' "$_ingress_order_test"
    fi
    if _gw_routes_test="$(python3 "$ROOT/tests/test_gw_routes.py" 2>&1)"; then
        ok "gateway domain routes reconcile DNS, routing, firewall and settings"
    else
        bad "gateway domain routes reconcile DNS, routing, firewall and settings"
        printf '%s\n' "$_gw_routes_test"
    fi
    if _route_diag_test="$(python3 "$ROOT/tests/test_route_diag.py" 2>&1)"; then
        ok "route diagnostic counts only a real 200 download"
    else
        bad "route diagnostic counts only a real 200 download"
        printf '%s\n' "$_route_diag_test"
    fi
    if _provider_guard_test="$(python3 "$ROOT/tests/test_provider_guards.py" 2>&1)"; then
        ok "provider profiles and links stay away from local services and files"
    else
        bad "provider profiles and links stay away from local services and files"
        printf '%s\n' "$_provider_guard_test"
    fi
    if _shell_guard_test="$(python3 "$ROOT/tests/test_shell_guards.py" 2>&1)"; then
        ok "lock, installer, units, diagnostic and rebuild guards hold"
    else
        bad "lock, installer, units, diagnostic and rebuild guards hold"
        printf '%s\n' "$_shell_guard_test"
    fi
    # ShellCheck is the slowest static check; run it alongside the others and
    # report it at the end of this tier.
    _sc_log=""
    if have shellcheck; then
        _sc_log="$(mktemp)"
        shellcheck -s sh "$SRC/proxy-unifi" "$SRC/on_boot.sh" "$ROOT/install.sh" \
            "$ROOT/tests/run.sh" "$ROOT/tests/lifecycle.sh" "$ROOT/tests/ingress-lab.sh" \
            "$ROOT/tools/lan-route-diag.sh" > "$_sc_log" 2>&1 &
        _sc_pid=$!
    else printf '  skip shellcheck (not installed)\n'; fi
    if have dash; then
        _d=0
        for f in "$SRC/proxy-unifi" "$SRC/on_boot.sh" "$ROOT/install.sh" "$ROOT/tests/lifecycle.sh" \
                 "$ROOT/tests/ingress-lab.sh"; do
            dash -n "$f" 2>/dev/null || _d=1
        done
        if [ "$_d" = 0 ]; then ok "dash -n"; else bad "dash -n"; fi
    else printf '  skip dash -n (not installed)\n'; fi
    # The embedded unifi-common unit must stay loadable: an unbalanced quote in
    # ExecStart makes systemd drop the line and refuse the whole unit.
    _ud="$(mktemp -d)"
    sed -n "/^    cat > \"\$_unit\" <<'EOF'/,/^EOF/p" "$ROOT/install.sh" | sed '1d;$d' > "$_ud/udm-boot.service"
    sed "s|fi'\\\\'\$|fi'\\\\''|" "$_ud/udm-boot.service" > "$_ud/broken.service"
    if python3 - "$_ud/udm-boot.service" <<'PY'
import shlex, subprocess, sys
line = [l for l in open(sys.argv[1]) if l.startswith("ExecStart=")][0][10:].rstrip("\n")
argv = shlex.split(line)
assert argv[:2] == ["bash", "-c"] and len(argv) == 3
subprocess.check_call(["bash", "-n", "-c", argv[2]])
PY
    then ok "unifi-common boot unit parses"; else bad "unifi-common boot unit parses"; fi
    if have systemd-analyze; then
        if systemd-analyze verify "$_ud/udm-boot.service" >/dev/null 2>&1 \
           && ! systemd-analyze verify "$_ud/broken.service" >/dev/null 2>&1
        then ok "systemd verifies unifi-common boot unit"; else bad "systemd verifies unifi-common boot unit"; fi
    fi
    rm -rf "$_ud"
    if python3 -m py_compile "$SRC"/mkxray.py "$SRC"/mksingbox.py "$SRC"/mksub.py "$SRC"/mkawg.py "$SRC"/mkjson.py "$SRC"/mkfallback.py "$SRC"/proxylib.py "$SRC"/safeexec.py 2>/dev/null
    then ok "python compile"; else bad "python compile"; fi
    rm -rf "$SRC/__pycache__"
    if grep -Fq "sys.version_info < (3, 9)" "$ROOT/install.sh" \
       && grep -Fq "Python 3.9 or newer is required" "$ROOT/install.sh" \
       && ! grep -F "Python 3.7" "$SRC"/*.py >/dev/null 2>&1
    then ok "Python 3.9 gateway floor"; else bad "Python 3.9 gateway floor"; fi

    # A timed-out validator must terminate its complete process group, not leave
    # a grandchild consuming resources after the wrapper returns.
    _sd="$(mktemp -d)"
    # shellcheck disable=SC2016 # $!/\$1 must expand inside the child shell
    python3 "$SRC/safeexec.py" --user "$(id -un)" --timeout 1 --memory-mb 64 --fsize-mb 1 -- \
        sh -c 'trap "" TERM; sleep 30 & trap "" TERM; echo $! > "$1/child"; wait' sh "$_sd" >/dev/null 2>"$_sd/error"
    _src=$?; _child="$(cat "$_sd/child" 2>/dev/null || true)"; _dead=1
    [ -n "$_child" ] && proc_alive "$_child" && _dead=0
    if [ "$_src" = 124 ] && [ "$_dead" = 1 ]; then ok "safe validator timeout kills process group"
    else bad "safe validator timeout kills process group"; [ "$_dead" = 1 ] || kill "$_child" 2>/dev/null || true; fi
    # A validator that exits leaves nothing behind, even a child ignoring TERM.
    # shellcheck disable=SC2016 # $!/$1 expand inside the child shell
    python3 "$SRC/safeexec.py" --user "$(id -un)" --timeout 30 --memory-mb 64 --fsize-mb 1 -- \
        sh -c 'trap "" TERM; sleep 30 & echo $! > "$1/left"; exit 0' sh "$_sd" >/dev/null 2>&1
    sleep 0.3
    if [ -s "$_sd/left" ] && proc_alive "$(cat "$_sd/left")"; then
        bad "safe validator leaves no process behind"; kill -9 "$(cat "$_sd/left")" 2>/dev/null
    else ok "safe validator leaves no process behind"; fi
    # A hang-up (an SSH session closing mid-ping) stops the validator's group too.
    # shellcheck disable=SC2016 # $$/$1 expand inside the child shell
    python3 "$SRC/safeexec.py" --user "$(id -un)" --timeout 30 --memory-mb 64 --fsize-mb 1 -- \
        sh -c 'echo $$ > "$1/hup"; exec sleep 30' sh "$_sd" >/dev/null 2>&1 &
    _sx=$!; _i=0
    while [ ! -s "$_sd/hup" ] && [ "$_i" -lt 100 ]; do _i=$((_i + 1)); sleep 0.05 2>/dev/null || sleep 1; done
    _hp="$(cat "$_sd/hup")"; _hb="$(ps -o stat=,comm= -p "$_hp" 2>/dev/null | tr -s ' ')"
    kill -HUP "$_sx" 2>/dev/null; _i=0
    while proc_alive "$_hp" && [ "$_i" -lt 60 ]; do _i=$((_i + 1)); sleep 0.05 2>/dev/null || sleep 1; done
    if proc_alive "$_hp"; then
        bad "safe validator stops its group on a hang-up (pid $_hp before: $_hb; after $_i waits: $(ps -o stat=,comm= -p "$_hp" | tr -s ' '); safeexec: $(ps -o stat=,comm= -p "$_sx" | tr -s ' '))"
        kill "$_hp" 2>/dev/null
    else ok "safe validator stops its group on a hang-up"; fi
    wait "$_sx" 2>/dev/null
    rm -rf "$_sd"
    if [ "$(uname -s)" = Linux ]; then
        python3 "$SRC/safeexec.py" --user "$(id -un)" --timeout 10 --memory-mb 64 --fsize-mb 1 -- \
            python3 -c 'import os,time; os.fork() or (x:=bytearray(96*1024*1024),time.sleep(2)); time.sleep(2)' >/dev/null 2>&1
        [ "$?" = 125 ] && ok "safe validator enforces resident-memory limit" \
            || bad "safe validator enforces resident-memory limit"
    fi

    if grep -E -- '--(link|secret-key|peer-pubkey)[[:space:]]+"?\$' "$SRC/proxy-unifi" >/dev/null 2>&1; then
        bad "proxy credentials and keys stay out of child argv"
    else
        ok "proxy credentials and keys stay out of child argv"
    fi

    # A failed AmneziaWG update must not leave an older core accepted.
    _aw="$(mktemp -d)"
    printf '#!/bin/sh\necho "sing-box version proxy-unifi-awg-1.1.0"\n' > "$_aw/amnezia-box"; chmod 755 "$_aw/amnezia-box"
    {
        echo "ABIN='$_aw/amnezia-box'; AWG_CORE_VERSION=3.1.20261116"
        echo 'fatal() { exit 1; }; cmd_install_awg() { return 1; }'
        fn_src _awg_version_ok ensure_awg
        echo 'ensure_awg'
    } > "$_aw/e.sh"
    if sh "$_aw/e.sh" 2>/dev/null; then bad "a failed AmneziaWG update rejects the older core"
    else ok "a failed AmneziaWG update rejects the older core"; fi
    rm -rf "$_aw"
    # A rollback renders the service from the restored settings, not from the
    # failed operation's values still in memory.
    _rr="$(mktemp -d)"
    {
        echo "SETTINGS='$_rr/settings.env'; SERVICE_FILE='$_rr/unit'; SERVICE_NAME=proxy-unifi; FB_SERVICE_NAME=f"
        cat <<'SH'
INGRESS=kernel
systemctl() { :; }; sub_any() { return 1; }; fw_reconcile() { :; }; write_fallback_timer() { :; }
write_service() { echo "$INGRESS" > "$SERVICE_FILE"; }
SH
        fn_src _uint _in_range load_settings restore_runtime_state
        # shellcheck disable=SC2016 # expands in the generated script
        echo 'mkdir -p "$1/s"; : > "$1/s/runtime-state"; restore_runtime_state "$1/s"; cat "$SERVICE_FILE"'
    } > "$_rr/r.sh"
    printf 'INGRESS="userspace"\n' > "$_rr/settings.env"; : > "$_rr/unit"
    if [ "$(sh "$_rr/r.sh" "$_rr" 2>/dev/null)" = userspace ]; then ok "a rollback renders the unit from the restored settings"
    else bad "a rollback renders the unit from the restored settings"; fi
    rm -rf "$_rr"

    _ud="$(mktemp -d)"
    {
        # shellcheck disable=SC2016 # $1 belongs to the generated helper script.
        echo '_uint() { case "$1" in ""|*[!0-9]*) return 1;; *) return 0;; esac; }'
        echo 'SUB_USER_AGENT_DEFAULT="Happ/2.0"'
        echo 'SUB_USER_AGENT_LEGACY_DEFAULT="proxy-unifi/1.1"'
        fn_src load_settings
    } > "$_ud/ua-lib.sh"
    cat > "$_ud/ua-check.sh" <<'SH'
. "$1"
SETTINGS="$2"; SUB_USER_AGENT="$SUB_USER_AGENT_DEFAULT"
load_settings
[ "$SUB_USER_AGENT" = "$3" ]
SH
    python3 - "$_ud/settings" <<'PY'
import sys
value = "".join(chr(x) for x in (0x43a, 0x438, 0x440, 0x438, 0x43b, 0x43b, 0x438, 0x446, 0x430))
open(sys.argv[1], "w", encoding="utf-8").write('SUB_USER_AGENT="%s"\n' % value)
PY
    if sh "$_ud/ua-check.sh" "$_ud/ua-lib.sh" "$_ud/settings" "Happ/2.0"; then ok "settings User-Agent rejects non-ASCII"
    else bad "settings User-Agent rejects non-ASCII"; fi
    printf '%s\n' 'SUB_USER_AGENT="proxy-unifi/1.1"' > "$_ud/settings"
    if sh "$_ud/ua-check.sh" "$_ud/ua-lib.sh" "$_ud/settings" "Happ/2.0"; then ok "settings User-Agent migrates legacy default"
    else bad "settings User-Agent migrates legacy default"; fi
    printf '%s\n' 'SUB_USER_AGENT="Streisand/1.0"' > "$_ud/settings"
    if sh "$_ud/ua-check.sh" "$_ud/ua-lib.sh" "$_ud/settings" "Streisand/1.0"; then ok "settings User-Agent preserves custom value"
    else bad "settings User-Agent preserves custom value"; fi
    rm -rf "$_ud"

    _ed="$(mktemp -d)"
    {
        fn_src wg_endpoint
        fn_src format_endpoint
        cat <<'SH'
WG_LISTEN="127.0.0.1"; WG_PORT="51821"
[ "$(wg_endpoint)" = "127.0.0.1:51821" ] || exit 1
WG_LISTEN="2001:db8::1"; WG_PORT="51821"
[ "$(wg_endpoint)" = "[2001:db8::1]:51821" ] || exit 1
[ "$(format_endpoint "2001:db8::2" 443)" = "[2001:db8::2]:443" ] || exit 1
[ "$(format_endpoint "vpn.example" 443)" = "vpn.example:443" ] || exit 1
SH
    } > "$_ed/endpoint.sh"
    if sh "$_ed/endpoint.sh"; then ok "CLI WireGuard endpoint formats IPv6"
    else bad "CLI WireGuard endpoint formats IPv6"; fi
    rm -rf "$_ed"

    _ping_proxy="$(fn_src _probe_start ping_proxy)"
    # shellcheck disable=SC2016 # Match literal variables in the extracted source.
    if printf '%s\n' "$_ping_proxy" | grep -Fq '_proxy_scheme="socks5h"' \
       && printf '%s\n' "$_ping_proxy" | grep -Fq '_proxy_scheme="socks5"' \
       && printf '%s\n' "$_ping_proxy" | grep -Fq '"${_proxy_scheme}://127.0.0.1:${_port}"'
    then ok "AWG latency probe resolves before SOCKS"; else bad "AWG latency probe resolves before SOCKS"; fi

    _hd="$(mktemp -d)"
    {
        echo 'py() { python3 "$@"; }'
        sed -n 's/^AWG_CORE_VERSION="\([^"]*\)"/AWG_CORE_VERSION="\1"/p' "$SRC/proxy-unifi"
        fn_src xray_min_safe_sha256
        fn_src awg_core_sha256
        fn_src xray_tag_at_least
        cat <<'SH'
[ "$(xray_min_safe_sha256 64)" = aa11c3685c71da0ffc71e511db50404609e7e963bb914b048f59a6a00af8930e ]
[ "$(xray_min_safe_sha256 arm64-v8a)" = 89cfe01674d7c9f6847b7dd9389537be9acb3b9dc3c6cb9fdeba87a3e4e57fc1 ]
[ "$(xray_min_safe_sha256 arm32-v7a)" = c623b8d08d02d7a20be697619fde11c6745efb08ac5cb332ab0ff15fe567aad6 ]
! xray_min_safe_sha256 mips >/dev/null 2>&1
[ "$AWG_CORE_VERSION" = 3.1.20261116 ]
[ "$(awg_core_sha256 amd64)" = f549b75aa42fe6a43164971f25738853d3c93c81194fb9c06a809f7ba686e591 ]
[ "$(awg_core_sha256 arm64)" = 9ead83f8494c43a0fcb71949fac4dde45a862e9961b3a4d993c80b66dcde0934 ]
[ "$(awg_core_sha256 armv7)" = 8e7749321f42fa3f2f6374a258602872aff5071495fe0b718a41ab202e7cc3bd ]
! awg_core_sha256 mips >/dev/null 2>&1
xray_tag_at_least v26.7.11 v26.7.11
xray_tag_at_least v27.1.1 v26.7.11
! xray_tag_at_least v26.7.10 v26.7.11
! xray_tag_at_least latest v26.7.11 >/dev/null 2>&1
SH
    } > "$_hd/hashes.sh"
    if sh "$_hd/hashes.sh"; then ok "core security floors and immutable digests"
    else bad "core security floors and immutable digests"; fi
    rm -rf "$_hd"

    _ad="$(mktemp -d)"
    mkdir -p "$_ad/package"
    cat > "$_ad/package/amnezia-box" <<'SH'
#!/bin/sh
[ "${1:-}" = version ] || exit 2
echo 'sing-box version proxy-unifi-awg-3.1.20261116'
SH
    chmod 0755 "$_ad/package/amnezia-box"
    python3 - "$_ad/good.tgz" "$_ad/package" "$_ad/bad.tgz" <<'PY'
import io,sys,tarfile
with tarfile.open(sys.argv[1], "w:gz") as archive:
    archive.add(sys.argv[2], arcname="proxy-unifi-amnezia-box")
with tarfile.open(sys.argv[3], "w:gz") as archive:
    member=tarfile.TarInfo("../escape")
    member.size=1
    archive.addfile(member,io.BytesIO(b"x"))
PY
    cat > "$_ad/install-awg.sh" <<'SH'
set -eu
BIN_DIR="$WORK/bin"; ABIN="$BIN_DIR/amnezia-box"; RUN_DIR=""
AWG_CORE_VERSION=3.1.20261116; AWG_CORE_TAG=awg-core-v3.1.20261116
AWG_CORE_RELEASES=https://invalid.example
have() { command -v "$1" >/dev/null 2>&1; }
sb_arch() { echo arm64; }
ensure_run_dir() { RUN_DIR="$WORK/run"; mkdir -p "$RUN_DIR"; }
download_to() { cp "$ARCHIVE" "$2"; }
awg_core_sha256() { printf '%s\n' "$EXPECTED"; }
verify_sha256() {
    _got="$(python3 - "$1" <<'PY'
import hashlib,sys
print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())
PY
)"
    [ "$_got" = "$2" ]
}
py() { python3 "$@"; }
current_engine() { echo xray; }
info() { :; }; err() { :; }; c_grn() { :; }
core_version() { "$1" version | head -1; }
SH
    fn_src safe_untar _swap_core _install_core cmd_install_awg >> "$_ad/install-awg.sh"
    cat >> "$_ad/install-awg.sh" <<'SH'
cmd_install_awg
[ -x "$ABIN" ]
"$ABIN" version | grep -q 'proxy-unifi-awg-3.1.20261116'
[ ! -e "$ABIN.new" ] && [ ! -e "$ABIN.bak" ] && [ ! -e "$ABIN.bak.new" ]
SH
    _good_digest="$(sha256_of "$_ad/good.tgz")"
    _bad_digest="$(sha256_of "$_ad/bad.tgz")"
    _awg_install_ok=1
    WORK="$_ad/work" ARCHIVE="$_ad/good.tgz" EXPECTED="$_good_digest" \
        sh "$_ad/install-awg.sh" || _awg_install_ok=0
    _old_core="$(sha256_of "$_ad/work/bin/amnezia-box")"
    if WORK="$_ad/work" ARCHIVE="$_ad/bad.tgz" EXPECTED="$_bad_digest" \
        sh "$_ad/install-awg.sh" >/dev/null 2>&1; then
        _awg_install_ok=0
    fi
    [ ! -e "$_ad/work/escape" ] || _awg_install_ok=0
    [ "$(sha256_of "$_ad/work/bin/amnezia-box")" = "$_old_core" ] \
        || _awg_install_ok=0
    [ "$_awg_install_ok" = 1 ] && ok "AWG core installer validates and safely promotes archive" \
        || bad "AWG core installer validates and safely promotes archive"

    # A geo update leaves files the service account can read.
    _gd="$(mktemp -d)"; mkdir -p "$_gd/bin"
    {
        cat <<'SH'
set -eu; umask 077
BIN_DIR="$WORK/bin"; RUN_DIR="$WORK"; SERVICE_NAME=proxy-unifi; GEO_BACKUP=""
ensure_run_dir() { :; }; info() { :; }; c_grn() { :; }; systemctl() { return 3; }
resolve_latest_tag() { echo v1; }; github_asset_digest() { echo x; }; verify_sha256() { :; }
download_to() { echo data > "$2"; }
SH
        fn_src _restore_update_backup cmd_geo_update
        # shellcheck disable=SC2016 # expands in the child shell
        echo 'cmd_geo_update; ls -l "$BIN_DIR"/geoip.dat "$BIN_DIR"/geosite.dat | cut -c1-10'
    } > "$_gd/geo.sh"
    if [ "$(WORK="$_gd" sh "$_gd/geo.sh" 2>&1 | sort -u)" != "-rw-r--r--" ]; then
        bad "geo update leaves files the service can read"
    else ok "geo update leaves files the service can read"; fi
    rm -rf "$_gd"
    rm -rf "$_ad"

    # The installer-wide rollback must restore scripts, all cores, and geo
    # assets from one retained promotion backup.
    _id="$(mktemp -d)"
    mkdir -p "$_id/live" "$_id/backup"
    for _f in proxy-unifi mkxray.py mksingbox.py mksub.py mkawg.py mkjson.py mkfallback.py proxylib.py safeexec.py \
              xray sing-box amnezia-box geoip.dat geosite.dat; do
        printf old > "$_id/backup/$_f"; printf new > "$_id/live/$_f"
    done
    printf old > "$_id/backup/on_boot.sh"; printf new > "$_id/on_boot.sh"; : > "$_id/marker"
    cat > "$_id/restore.sh" <<SH
PROMOTION_MARKER='$_id/marker'
PROMOTION_BACKUP='$_id/backup'
BIN_DIR='$_id/live'
ONBOOT_DST='$_id/on_boot.sh'
SH
    {
        grep '^SCRIPTS=' "$ROOT/install.sh"
        awk '/^restore_promotion\(\) \{/,/^}/' "$ROOT/install.sh"
        echo 'restore_promotion'
    } >> "$_id/restore.sh"
    _install_restore=1
    if sh "$_id/restore.sh"; then
        for _f in proxy-unifi mkawg.py xray sing-box amnezia-box geoip.dat geosite.dat; do
            [ "$(cat "$_id/live/$_f")" = old ] || _install_restore=0
        done
        [ "$(cat "$_id/on_boot.sh")" = old ] || _install_restore=0
        [ ! -e "$_id/marker" ] || _install_restore=0
    else
        _install_restore=0
    fi
    [ "$_install_restore" = 1 ] && ok "installer rollback restores scripts, cores, and assets" \
        || bad "installer rollback restores scripts, cores, and assets"

    # The documented "curl ... | sh" bootstrap must not take files from the
    # current directory; running a clone's own install.sh uses that clone.
    _bs="$(mktemp -d)"; mkdir -p "$_bs/src"; printf '#!/bin/sh\n' > "$_bs/src/proxy-unifi"
    sed -n '/^# Resolve where we copy source files from/,/^CACHEBUST=/p' "$ROOT/install.sh" | sed '$d' > "$_bs/install.sh"
    # shellcheck disable=SC2016 # expands in the generated script
    printf 'echo "[$SCRIPT_DIR]"\n' >> "$_bs/install.sh"
    _piped="$(cd "$_bs" && sh < "$_bs/install.sh")"
    _file="$(cd / && sh "$_bs/install.sh")"
    if [ "$_piped" = "[]" ] && [ "$_file" = "[$(cd "$_bs" && pwd)]" ]
    then ok "piped installer ignores a src/ folder in the current directory"
    else bad "piped installer ignores a src/ folder in the current directory (got: $_piped / $_file)"; fi
    # Nothing is promoted when the service-state snapshot (needed to roll back) fails,
    # even though the installer runs this function in an if (where set -e is off).
    _pf="$_bs/promote"; mkdir -p "$_pf"
    {
        echo "WORKDIR='$_pf/w'; BIN_DIR='$_pf/bin'; PROMOTION_BACKUP='$_pf/backup'"
        echo "PROMOTION_MARKER='$_pf/marker'; ONBOOT_DST='$_pf/onboot'; PYTHON=python3; PROXY_UNIFI_RAW=1"
        cat <<'SH'
fetch() { if [ "$1" = proxy-unifi ]; then printf '#!/bin/sh\n:\n' > "$2"; else printf '# x\n' > "$2"; fi; }
snapshot_service_state() { return 37; }
SH
        sed -n '/^_install_files_locked() {/,/^}/p' "$ROOT/install.sh"
        cat <<'SH'
set -e; mkdir -p "$WORKDIR"; if _install_files_locked; then exit 1; fi
SH
    } > "$_pf/run.sh"
    if sh "$_pf/run.sh" 2>/dev/null && [ ! -e "$_pf/bin/proxy-unifi" ] && [ ! -e "$_pf/marker" ]
    then ok "installer promotes nothing without its service-state snapshot"
    else bad "installer promotes nothing without its service-state snapshot"; fi
    rm -rf "$_bs"
    rm -rf "$_id"

    # Before restoring older scripts, a rollback removes the kernel WireGuard
    # path with the new ones (older scripts may not know it); a successful
    # install leaves the running path alone.
    _id="$(mktemp -d)"
    mkdir -p "$_id/bin"
    printf '#!/bin/sh\necho "cli $*" >> "%s/log"\n' "$_id" > "$_id/bin/proxy-unifi"
    chmod 755 "$_id/bin/proxy-unifi"
    {
        cat <<SH
KERNEL_INGRESS_MARKER='$_id/kernel'; PROMOTION_MARKER='$_id/promotion'
SERVICE_STATE_MARKER='$_id/state'; BIN_DIR='$_id/bin'; LOG_FILE='$_id/log'
GW_ROUTES_MARKER='$_id/gateway'
SH
        cat <<'SH'
ACTIVE_PID=""
log() { echo "$*" >> "$LOG_FILE"; }
systemctl() { log "systemctl $*"; }
restore_promotion() { log restore_promotion; }
restore_service_state() { log restore_service_state; }
release_install_lock() { :; }
red() { :; }
SH
        awk '/^(teardown_kernel_ingress|teardown_gw_routes|cleanup)\(\) \{/,/^}/' "$ROOT/install.sh"
        # shellcheck disable=SC2016 # expanded by the generated script
        echo 'WORKDIR="$(mktemp -d)"; cleanup 1'
    } > "$_id/cleanup.sh"
    _rollback() {  # <markers...>: run the installer's cleanup, print its calls
        rm -f "$_id/log" "$_id/kernel" "$_id/promotion" "$_id/state" "$_id/gateway"
        for _m in "$@"; do : > "$_id/$_m"; done
        sh "$_id/cleanup.sh" 2>/dev/null
        tr '\n' ';' < "$_id/log"
    }
    _teardown_ok=1
    [ "$(_rollback kernel promotion state)" = "systemctl stop proxy-unifi.service;cli _ingress-down;restore_promotion;restore_service_state;" ] \
        || _teardown_ok=0
    [ "$(_rollback promotion state)" = "restore_promotion;restore_service_state;" ] || _teardown_ok=0
    [ "$(_rollback kernel)" = "restore_promotion;restore_service_state;" ] || _teardown_ok=0
    [ "$(_rollback kernel gateway promotion state)" = "systemctl stop proxy-unifi.service;cli _ingress-down;cli _gw-down;restore_promotion;restore_service_state;" ] \
        || _teardown_ok=0
    [ "$(_rollback gateway promotion)" = "cli _gw-down;restore_promotion;restore_service_state;" ] \
        || _teardown_ok=0
    [ "$(_rollback kernel gateway)" = "restore_promotion;restore_service_state;" ] || _teardown_ok=0
    [ "$_teardown_ok" = 1 ] && ok "installer rollback removes the kernel path and gateway routes first" \
        || bad "installer rollback removes the kernel path and gateway routes first"
    rm -rf "$_id"

    _bd="$(mktemp -d)"
    mkdir -p "$_bd/archive-root/src" "$_bd/work"
    for _f in proxy-unifi mkxray.py mksingbox.py mksub.py mkawg.py mkjson.py mkfallback.py proxylib.py safeexec.py on_boot.sh; do
        printf 'bundle:%s\n' "$_f" > "$_bd/archive-root/src/$_f"
    done
    python3 - "$_bd/source.tgz" "$_bd/archive-root" <<'PY'
import sys
import tarfile
with tarfile.open(sys.argv[1], "w:gz") as archive:
    archive.add(sys.argv[2], arcname="proxy-unifi-test")
PY
    cat > "$_bd/bundle.sh" <<SH
WORKDIR='$_bd/work'
PYTHON=python3
PROJECT_REPO='ignored'
PROXY_UNIFI_RAW=''
bounded_curl() { cp '$_bd/source.tgz' "\$2"; }
SCRIPT_DIR=''
REPO_RAW='https://invalid'
CACHEBUST=1
SH
    {
        grep '^SCRIPTS=' "$ROOT/install.sh"
        sed -n '/^prepare_source_bundle() {/,/^}/p' "$ROOT/install.sh"
        sed -n '/^fetch() {/,/^}/p' "$ROOT/install.sh"
        cat <<'SH'
printf '%040d\n' 1 > "$WORKDIR/repo-sha"
prepare_source_bundle || exit 1
fetch mkawg.py "$WORKDIR/out" 0644 || exit 1
grep -q '^bundle:mkawg.py$' "$WORKDIR/out"
SH
    } >> "$_bd/bundle.sh"
    if sh "$_bd/bundle.sh"; then ok "installer source archive fallback"
    else bad "installer source archive fallback"; fi
    rm -rf "$_bd"

    _ld="$(mktemp -d)"
    cat > "$_ld/listeners.sh" <<'SH'
have() { return 0; }
ss() {
    echo 'State Recv-Q Send-Q Local Address:Port Peer Address:Port'
    case "$1" in
        -lun) echo 'UNCONN 0 0 127.0.0.1:51821 0.0.0.0:*' ;;
        -ltn) echo 'LISTEN 0 4096 127.0.0.1:1080 0.0.0.0:*' ;;
    esac
}
SH
    sed -n '/^_socket_listening() {/,/^tcp_socket_listening()/p' "$SRC/proxy-unifi" >> "$_ld/listeners.sh"
    cat >> "$_ld/listeners.sh" <<'SH'
socket_listening 51821 && ! socket_listening 1080 \
    && tcp_socket_listening 1080 && ! tcp_socket_listening 51821
SH
    if sh "$_ld/listeners.sh"; then ok "listener checks distinguish UDP and TCP"
    else bad "listener checks distinguish UDP and TCP"; fi
    rm -rf "$_ld"

    # external-exposure guard: the rendered systemd unit must firewall the
    # sing-box (0.0.0.0) WG port BEFORE it binds, and must NOT firewall xray
    # (loopback-only) -- clearing any stale rule instead.
    _ud="$(mktemp -d)"
    cat > "$_ud/h.sh" <<'SH'
    SBIN=/b/sing-box; ABIN=/b/amnezia-box; XRAY=/b/xray; CONFIG=/c/config.json; POOL_DIR=/c/pool
BIN_DIR=/b; ROOT=/r; SERVICE_FILE="$WORK/unit"; INGRESS_OVERLAY=/run/x/ingress.json
current_engine() { echo "$ENG"; }
ingress_wanted() { [ "${KERNEL:-0}" = 1 ]; }
prepare_service_permissions() { :; }
systemctl() { :; }
atomic_write() { cat > "$1"; }
cpu_count() { echo "${NCPU:-4}"; }
SH
    {
        sed -n '/^CORE_GO[A-Z]*=/p' "$SRC/proxy-unifi"
        fn_src core_gomaxprocs
        awk '/^write_service\(\) \{/,/^}/' "$SRC/proxy-unifi"
        echo 'write_service'
    } >> "$_ud/h.sh"
    # Every start first removes a kernel ingress left by an Xray core.
    _pre_down='ExecStartPre=-+/b/proxy-unifi _ingress-down'
    _fw_ok=1
    ENG=singbox  WORK="$_ud" sh "$_ud/h.sh" 2>/dev/null
    [ "$(grep '^ExecStartPre=' "$_ud/unit")" = "$_pre_down
ExecStartPre=+/b/proxy-unifi _fw-lock" ] || _fw_ok=0
    grep -q '^ExecStopPost=-+/b/proxy-unifi _fw-unlock$' "$_ud/unit" || _fw_ok=0
    # sing-box 1.14 exits at start unless it can read interfaces and routes.
    grep -q '^RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK$' "$_ud/unit" || _fw_ok=0
    ENG=awg      WORK="$_ud" sh "$_ud/h.sh" 2>/dev/null
    grep -q '^ExecStart=/b/amnezia-box run -c /c/config.json$' "$_ud/unit" || _fw_ok=0
    [ "$(grep '^ExecStartPre=' "$_ud/unit")" = "$_pre_down
ExecStartPre=+/b/proxy-unifi _fw-lock" ] || _fw_ok=0
    grep -q '^ExecStopPost=-+/b/proxy-unifi _fw-unlock$' "$_ud/unit" || _fw_ok=0
    ENG=xray     WORK="$_ud" sh "$_ud/h.sh" 2>/dev/null
    [ "$(grep '^ExecStartPre=' "$_ud/unit")" = "$_pre_down" ] || _fw_ok=0
    grep -q '_fw-lock' "$_ud/unit" && _fw_ok=0          # xray must NOT lock a port
    [ "$_fw_ok" = 1 ] && ok "singbox/AWG WG port firewalled (unit)" || bad "singbox/AWG WG port firewalled (unit)"
    # A failed start says what the health check saw.
    {
        cat <<'SH'
set -eu; SERVICE_NAME=proxy-unifi; WG_PORT=51821
systemctl() { printf 'MainPID=42\nActiveState=active\n'; }
ingress_active() { return 1; }
ss() { echo 'UNCONN 0  0   0.0.0.0:51821  0.0.0.0:*  users:(("sing-box",pid=42,fd=8))'; }
SH
        fn_src health_why
        echo 'health_why'
    } > "$_ud/why.sh"
    [ "$(sh "$_ud/why.sh")" = 'MainPID=42 ActiveState=active UDP 51821: UNCONN 0 0 0.0.0.0:51821 0.0.0.0:* users:(("sing-box",pid=42,fd=8)); kernel ingress off' ] \
        && ok "a failed start reports what the health check saw" \
        || bad "a failed start reports what the health check saw (got: $(sh "$_ud/why.sh" 2>&1))"
    # A test core whose config the generator refused says why.
    {
        printf '_cfg=%s\n' "$_ud/ping.json"
        echo 'err() { echo "error: $*"; }; _ping_cleanup() { :; }'
        fn_src _probe_fail
        echo '_probe_fail "could not build test config"'
    } > "$_ud/pf.sh"
    printf 'mksingbox: error: unsupported cipher\n' > "$_ud/ping.json.err"
    [ "$(sh "$_ud/pf.sh")" = "error: could not build test config (unsupported cipher)" ] \
        && ok "a refused test config names the generator's reason" \
        || bad "a refused test config names the generator's reason (got: $(sh "$_ud/pf.sh" 2>&1))"
    # Kernel ingress: built before the core, loaded last, torn down after it;
    # only then may the core bind transparent sockets.
    _ki_ok=1
    grep -q '^ExecStart=/b/xray run -config /c/config.json$' "$_ud/unit" || _ki_ok=0
    grep -q '^CapabilityBoundingSet=$' "$_ud/unit" || _ki_ok=0
    grep -q '^AmbientCapabilities=$' "$_ud/unit" || _ki_ok=0
    ENG=xraypool WORK="$_ud" sh "$_ud/h.sh" 2>/dev/null
    grep -q '^ExecStart=/b/xray run -confdir /c/pool$' "$_ud/unit" || _ki_ok=0
    KERNEL=1 ENG=xray WORK="$_ud" sh "$_ud/h.sh" 2>/dev/null
    [ "$(grep '^ExecStartPre=' "$_ud/unit")" = 'ExecStartPre=+/b/proxy-unifi _ingress-up' ] || _ki_ok=0
    grep -q '^ExecStopPost=-+/b/proxy-unifi _ingress-down$' "$_ud/unit" || _ki_ok=0
    grep -q '^ExecStart=/b/xray run -config /c/config.json -config /run/x/ingress.json$' "$_ud/unit" || _ki_ok=0
    grep -q '^CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE$' "$_ud/unit" || _ki_ok=0
    grep -q '^AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE$' "$_ud/unit" || _ki_ok=0
    grep -q '^NoNewPrivileges=true$' "$_ud/unit" || _ki_ok=0
    KERNEL=1 ENG=xraypool WORK="$_ud" sh "$_ud/h.sh" 2>/dev/null
    grep -q '^ExecStart=/b/xray run -config /c/pool/01-provider.json -config /c/pool/99-overlay.json -config /run/x/ingress.json$' "$_ud/unit" || _ki_ok=0
    # sing-box runs the config the hook writes, behind its port guard as before.
    KERNEL=1 ENG=singbox WORK="$_ud" sh "$_ud/h.sh" 2>/dev/null
    [ "$(grep '^ExecStartPre=' "$_ud/unit")" = 'ExecStartPre=+/b/proxy-unifi _ingress-up
ExecStartPre=+/b/proxy-unifi _fw-lock' ] || _ki_ok=0
    [ "$(grep '^ExecStopPost=' "$_ud/unit")" = 'ExecStopPost=-+/b/proxy-unifi _ingress-down
ExecStopPost=-+/b/proxy-unifi _fw-unlock' ] || _ki_ok=0
    grep -q '^ExecStart=/b/sing-box run -c /run/x/ingress.json$' "$_ud/unit" || _ki_ok=0
    grep -q '^ConditionPathExists=/c/config.json$' "$_ud/unit" || _ki_ok=0
    grep -q '^AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE$' "$_ud/unit" || _ki_ok=0
    [ "$_ki_ok" = 1 ] && ok "kernel WireGuard ingress wired into the unit" \
        || bad "kernel WireGuard ingress wired into the unit"
    # The core's parallelism comes from GOMAXPROCS (no quota, default weight in
    # its own cgroup), and its Go heap stays below the unit's memory ceiling.
    _cpu_ok=1
    grep -q '^CPUQuota=' "$_ud/unit" && _cpu_ok=0
    grep -q '^CPUWeight=' "$_ud/unit" && _cpu_ok=0
    grep -q '^Environment=GOGC=' "$_ud/unit" && _cpu_ok=0
    grep -q '^CPUAccounting=yes$' "$_ud/unit" || _cpu_ok=0
    grep -q '^Environment=GOMAXPROCS=3$' "$_ud/unit" || _cpu_ok=0
    grep -q '^MemoryMax=512M$' "$_ud/unit" || _cpu_ok=0
    grep -q '^Environment=GOMEMLIMIT=384MiB$' "$_ud/unit" || _cpu_ok=0
    # shellcheck disable=SC2016 # $NCPU and $c expand in the generated script
    {
        echo 'cpu_count() { echo "$NCPU"; }'
        fn_src core_gomaxprocs
        echo 'for c in 1:1 2:2 3:2 4:3 8:7; do [ "$(NCPU=${c%:*} core_gomaxprocs)" = "${c#*:}" ] || exit 1; done'
    } > "$_ud/procs.sh"
    sh "$_ud/procs.sh" || _cpu_ok=0
    [ "$_cpu_ok" = 1 ] && ok "service unit sizes Go threads to leave a CPU free" \
        || bad "service unit sizes Go threads to leave a CPU free"
    rm -rf "$_ud"

    # Exercise firewall ownership and IPv6 fail-closed behavior against a stateful
    # iptables mock rather than only grepping the rendered unit.
    _fd="$(mktemp -d)"
    # An ordered iptables model: INPUT keeps rule order, the guard chain keeps
    # its ports, -S prints rules the way iptables does, and every flush is logged.
    cat > "$_fd/fw.sh" <<'SH'
FW_CHAIN=PROXY_UNIFI_WG; INGRESS_IN_CHAIN=PROXY_UNIFI_IN; WG_PORT=51821; D="$WORK"; FAIL6=0; FAILADD=0
load_settings() { :; }; err() { :; }; have() { command -v "$1" >/dev/null 2>&1; }
_port_of() { printf '%s\n' "$*" | sed -n 's/.*--dport \([0-9]*\).*/\1/p'; }
mock_iptables() {
    _fam="$1"; shift; _in="$D/$_fam.input"; _ch="$D/$_fam.chain"; touch "$_in"
    case "$1:$2" in
        -N:"$FW_CHAIN") [ ! -f "$_ch" ] || return 1; : > "$_ch" ;;
        -F:"$FW_CHAIN") echo flush >> "$D/$_fam.log"; [ -f "$_ch" ] || return 1; : > "$_ch" ;;
        -X:"$FW_CHAIN") rm -f "$_ch" ;;
        -A:"$FW_CHAIN") [ "$FAILADD" = 0 ] && [ -f "$_ch" ] || return 1; _port_of "$@" >> "$_ch" ;;
        -C:"$FW_CHAIN") [ -f "$_ch" ] && grep -qx "$(_port_of "$@")" "$_ch" ;;
        -D:"$FW_CHAIN") _x="$(_port_of "$@")"; grep -vx "$_x" "$_ch" > "$_ch.n"; mv "$_ch.n" "$_ch" ;;
        -S:"$FW_CHAIN") [ -f "$_ch" ] || return 1; echo "-N $FW_CHAIN"
            while read -r _x; do echo "-A $FW_CHAIN ! -i lo -p udp -m udp --dport $_x -j DROP"; done < "$_ch" ;;
        -I:INPUT) { echo "$5"; cat "$_in"; } > "$_in.n"; mv "$_in.n" "$_in" ;;
        -C:INPUT) grep -qx "$4" "$_in" ;;
        -D:INPUT) if [ "$3" = -j ]; then awk -v t="$4" '$0 == t && !d { d = 1; next } 1' "$_in" > "$_in.n"
                  else awk -v n="$3" 'NR != n' "$_in" > "$_in.n"; fi; mv "$_in.n" "$_in" ;;
        -S:INPUT) echo "-P INPUT ACCEPT"
            while read -r _x; do
                if [ "$_x" = ACCEPT_WG ]; then echo "-A INPUT -p udp -m udp --dport 51821 -j ACCEPT"
                else echo "-A INPUT -j $_x"; fi
            done < "$_in" ;;
        *) return 1 ;;
    esac
}
iptables() { mock_iptables v4 "$@"; }
ip6tables() { [ "$FAIL6" = 0 ] || return 1; mock_iptables v6 "$@"; }
SH
    sed -n '/^FW_CHAIN=/,/^ensure_service_user()/p' "$SRC/proxy-unifi" | sed '$d' >> "$_fd/fw.sh"
    cat >> "$_fd/fw.sh" <<'SH'
_ipv6_enabled() { return 0; }
fw_lock && fw_is_locked 51821 || exit 1
[ "$(cat "$D/v4.input")" = PROXY_UNIFI_WG ] && [ "$(cat "$D/v6.input")" = PROXY_UNIFI_WG ] || exit 1
# A correct guard is left alone: reconciling never flushes it (no unguarded gap).
rm -f "$D/v4.log"; fw_lock || exit 1; [ ! -e "$D/v4.log" ] || exit 1
# A repair that cannot add the rule keeps the rule already there.
FAILADD=1; fw_lock; FAILADD=0; fw_is_locked 51821 || exit 1
# An ACCEPT placed before the guard bypasses it: not reported as locked, and
# fw_lock puts the guard back in front (only the kernel ingress chain may precede it).
{ echo ACCEPT_WG; cat "$D/v4.input"; } > "$D/v4.n"; mv "$D/v4.n" "$D/v4.input"
if fw_is_locked 51821; then exit 1; fi
fw_lock && fw_is_locked 51821 || exit 1
# The old jump stays: deleting it by position could hit a rule UniFi inserted meanwhile.
[ "$(head -n 1 "$D/v4.input")" = PROXY_UNIFI_WG ] && [ "$(grep -c '^PROXY_UNIFI_WG$' "$D/v4.input")" = 2 ] || exit 1
{ echo PROXY_UNIFI_IN; cat "$D/v4.input"; } > "$D/v4.n"; mv "$D/v4.n" "$D/v4.input"
fw_is_locked 51821 || exit 1
# A new port: its rule is in place before the old one goes.
WG_PORT=51822; fw_lock && fw_is_locked 51822 || exit 1
[ "$(cat "$D/v4.chain")" = 51822 ] || exit 1
WG_PORT=51821; fw_lock || exit 1
fw_unlock
grep -q PROXY_UNIFI_WG "$D/v4.input" "$D/v6.input" && exit 1
# Without a working ip6tables the guard fails closed, and IPv4 protection stays.
FAIL6=1
if fw_lock; then exit 1; fi
grep -qx PROXY_UNIFI_WG "$D/v4.input" || exit 1
SH
    if WORK="$_fd" sh "$_fd/fw.sh"; then ok "firewall guard owns rules and fails closed on IPv6"
    else bad "firewall guard owns rules and fails closed on IPv6"; fi
    # Linux reports /proc/net/if_inet6 as size 0 even with addresses in it.
    if [ -r /proc/net/if_inet6 ] && grep -q . /proc/net/if_inet6; then
        # shellcheck disable=SC2016 # the function's body is evaluated in the child shell
        if sh -c "$(sed -n '/^_ipv6_enabled()/p' "$SRC/proxy-unifi"); _ipv6_enabled"
        then ok "IPv6 counts as enabled when the kernel lists addresses"
        else bad "IPv6 counts as enabled when the kernel lists addresses"; fi
    fi
    rm -rf "$_fd"

    # Kernel ingress only for Xray and sing-box cores on loopback with single IPv4 tunnel
    # addresses and the tools present.
    _kd="$(mktemp -d)"
    {
        cat <<'SH'
have() { case "$1" in ip|wg|iptables) [ "${NO_TOOLS:-0}" = 0 ] ;; *) command -v "$1" >/dev/null 2>&1 ;; esac; }
current_engine() { echo "$ENG"; }
SH
        fn_src _ingress_ipv4 ingress_supported ingress_configured ingress_wanted
        cat <<'SH'
for good in 10.7.0.1/32 10.7.0.1 192.168.1.255; do _ingress_ipv4 "$good" >/dev/null || exit 1; done
[ "$(_ingress_ipv4 10.7.0.1/32)" = 10.7.0.1 ] || exit 1
for bad in "" 10.7.0.1/24 10.7.0 10.7.0.1.5 10.7.0.256 fd00::1 10.7.0.1,10.7.0.2 .1.2.3 1..2.3; do
    if _ingress_ipv4 "$bad" >/dev/null; then echo "accepted '$bad'"; exit 1; fi
done
INGRESS=kernel; WG_LISTEN=127.0.0.1; XRAY_ADDR=10.7.0.1/32; UNIFI_ADDR=10.7.0.2/32
for ENG in xray xraypool singbox; do ingress_wanted || exit 1; done
ENG=awg; if ingress_wanted; then exit 1; fi
ENG=xray
if INGRESS=userspace ingress_wanted; then exit 1; fi
if WG_LISTEN=0.0.0.0 ingress_wanted; then exit 1; fi
if XRAY_ADDR=10.7.0.1/32,fd00::1/128 ingress_wanted; then exit 1; fi
if NO_TOOLS=1 ingress_wanted; then exit 1; fi
exit 0
SH
    } > "$_kd/decide.sh"
    if sh "$_kd/decide.sh"; then ok "kernel ingress only where it applies"
    else bad "kernel ingress only where it applies"; fi

    # The kernel overlay follows Xray's merge of the loaded configs and keeps
    # the private-target block Xray gives WireGuard inbounds on direct routes.
    {
        echo 'py() { python3 "$@"; }'
        echo 'INGRESS_HOST_IP=169.254.77.1; INGRESS_PORT=41820'
        echo "BIN_DIR='$SRC'"
        fn_src ingress_overlay_for
    } > "$_kd/overlay.sh"
    if python3 - "$_kd" <<'PY'
import json, os, subprocess, sys
work = sys.argv[1]
wg = {"tag": "in", "protocol": "wireguard", "sniffing": {"enabled": True, "routeOnly": True}}
def overlay(*configs):
    paths = []
    for number, config in enumerate(configs):
        paths.append(os.path.join(work, "c%d.json" % number))
        json.dump(config, open(paths[-1], "w"))
    run = subprocess.run(["sh", "-c", '. "$0/overlay.sh"; ingress_overlay_for "$@"', work] + paths,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    return json.loads(run.stdout) if run.returncode == 0 else None
allow = {"action": "allow", "ip": ["10.1.1.1/32"]}
result = overlay({"inbounds": [wg], "outbounds": [
    {"tag": "proxy", "protocol": "vless"},
    {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [allow]}},
    {"tag": "alias", "protocol": "direct"}, {"tag": "block", "protocol": "blackhole"}]})
inbound, = result["inbounds"]
assert (inbound["tag"], inbound["protocol"], inbound["port"]) == ("in", "dokodemo-door", 41820)
assert inbound["sniffing"] == wg["sniffing"]
direct, alias = result["outbounds"]
# Like Xray's own default for WireGuard traffic, the block follows the config's
# own rules (provider profiles arrive already cleaned, with the block first).
assert direct["tag"] == "direct" and direct["settings"]["finalRules"][0] == allow
assert direct["settings"]["finalRules"][1]["action"] == "block"
assert {"10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16"} <= set(direct["settings"]["finalRules"][1]["ip"])
assert alias["tag"] == "alias" and alias["settings"]["finalRules"][0]["action"] == "block"
# A provider pool's direct outbounds already end with the block: not added twice.
again = overlay({"inbounds": [wg], "outbounds": [direct]})["outbounds"][0]
assert again["settings"]["finalRules"] == direct["settings"]["finalRules"], again
# Nothing to guard: no outbounds in the overlay.
assert "outbounds" not in overlay({"inbounds": [wg], "outbounds": [{"tag": "p", "protocol": "vless"}]})
# A lone untagged direct outbound is replaced in place; beside another
# untagged outbound it cannot be, so kernel mode is refused.
assert overlay({"inbounds": [wg], "outbounds": [{"protocol": "freedom"}, {"tag": "p", "protocol": "vless"}]})
assert overlay({"inbounds": [wg], "outbounds": [{"protocol": "freedom"}, {"protocol": "blackhole"}]}) is None
# Later configs replace by tag, as Xray merges them.
socks = {"tag": "in", "protocol": "socks"}
assert overlay({"inbounds": [socks]}, {"inbounds": [wg]})["inbounds"][0]["tag"] == "in"
assert overlay({"inbounds": [wg]}, {"inbounds": [socks]}) is None
assert overlay({"inbounds": [wg, dict(wg, tag="other")]}) is None
PY
    then ok "kernel overlay keeps Xray's private-target guard"
    else bad "kernel overlay keeps Xray's private-target guard"; fi

    # Health: in kernel mode the kernel holds the WireGuard port and the core
    # must own the transparent listener; otherwise the core owns the port.
    {
        cat <<'SH'
WG_PORT=51821; INGRESS_PORT=41820; INGRESS_ACTIVE="$WORK/active"; SERVICE_NAME=proxy-unifi
have() { return 0; }
systemctl() { printf 'ActiveState=active\nMainPID=%s\n' "$$"; }
ss() {
    echo 'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process'
    case "$1" in
        -lun|-lunp) [ -z "${UDP:-}" ] || echo "UNCONN 0 0 0.0.0.0:51821 0.0.0.0:* $UDP" ;;
        -ltn|-ltnp) [ -z "${TCP:-}" ] || echo "LISTEN 0 4096 169.254.77.1:41820 0.0.0.0:* $TCP" ;;
    esac
}
SH
        fn_src ingress_active _socket_listening socket_listening tcp_socket_listening \
            socket_owned_by_pid service_healthy
        cat <<'SH'
own="users:((\"xray\",pid=$$,fd=3))"; other='users:(("xray",pid=1,fd=3))'
UDP="$own" service_healthy || exit 1
if UDP="$other" service_healthy; then exit 1; fi
if UDP=" " TCP="$own" service_healthy; then exit 1; fi
: > "$INGRESS_ACTIVE"
UDP=" " TCP="$own" service_healthy || exit 1
if UDP=" " TCP="$other" service_healthy; then exit 1; fi
if TCP="$own" service_healthy; then exit 1; fi
exit 0
SH
    } > "$_kd/health.sh"
    if WORK="$_kd" sh "$_kd/health.sh"; then ok "health check follows the ingress mode"
    else bad "health check follows the ingress mode"; fi
    rm -f "$_kd/active"

    # A profile the kernel path cannot take is still imported (with a warning);
    # the service then runs it on the core's own WireGuard.
    {
        cat <<'SH'
ETC_DIR="$WORK"; SERVICE_GROUP="$(id -gn)"; XRAY=/x; SBIN=/s
chown() { :; }   # the CLI hands the overlay to root; CI does not run as root
ingress_configured() { return 0; }
ingress_overlay_for() { [ "${OVERLAY:-1}" = 1 ] || { echo "no tagged inbound" >&2; return 1; }; echo '{}'; }
ingress_singbox_for() { echo '{}'; }
validate_as_service() { [ "${LOADS:-1}" = 1 ] && [ "$1" = "${CORE:-/x}" ]; }
fatal() { echo "fatal $*"; exit 9; }
c_ylw() { echo "$*"; }
SH
        fn_src validate_ingress_overlay
        cat <<'SH'
[ -z "$(validate_ingress_overlay xray a.json b.json)" ] || exit 1
_out="$(OVERLAY=0 validate_ingress_overlay xray a.json)" || exit 1
case "$_out" in *"(no tagged inbound)"*"core's own WireGuard"*) : ;; *) exit 1 ;; esac
_out="$(LOADS=0 validate_ingress_overlay xray a.json)" || exit 1
case "$_out" in *"(xray rejected the kernel-mode overlay)"*) : ;; *) exit 1 ;; esac
[ -z "$(CORE=/s validate_ingress_overlay singbox a.json)" ] || exit 1
_out="$(CORE=/s LOADS=0 validate_ingress_overlay singbox a.json)" || exit 1
case "$_out" in *"(sing-box rejected the kernel-mode config)"*) : ;; *) exit 1 ;; esac
for _left in "$WORK"/.ingress.*; do [ ! -e "$_left" ] || exit 1; done   # no temp overlay left
SH
    } > "$_kd/validate.sh"
    if WORK="$_kd" sh "$_kd/validate.sh"; then ok "an unsuitable profile is imported with a warning"
    else bad "an unsuitable profile is imported with a warning"; fi

    # AmneziaWG profiles open in nano, or in vi where the gateway has no nano.
    {
        cat <<'SH'
have() { case "$1" in nano) [ "$NANO" = 1 ] ;; vi) [ "$VI" = 1 ] ;; *) return 1 ;; esac; }
fatal() { echo "fatal $*"; exit 9; }
SH
        fn_src awg_editor
        cat <<'SH'
NANO=1 VI=1; awg_editor create; [ "$AWG_EDITOR" = nano ] && [ "$AWG_SAVE" = "press Ctrl+X, Y, Enter" ] || exit 1
NANO=0; awg_editor edit; [ "$AWG_EDITOR" = vi ] || exit 1
case "$AWG_SAVE" in *":wq"*) : ;; *) exit 1 ;; esac
VI=0; [ "$(awg_editor edit)" = "fatal an editor (nano or vi) is required to edit AmneziaWG profiles" ] || exit 1
SH
    } > "$_kd/editor.sh"
    if sh "$_kd/editor.sh"; then ok "AmneziaWG profiles open in nano, else vi"
    else bad "AmneziaWG profiles open in nano, else vi"; fi

    # A core that fails its health check on the kernel path is restarted once on
    # the core's own WireGuard; if that fails too, the next start tries the kernel again.
    {
        cat <<'SH'
CONFIG="$WORK/config.json"; POOL_DIR="$WORK/pool"; SERVICE_NAME=proxy-unifi
INGRESS_RUN="$WORK/run"; INGRESS_FAILS="$WORK/run/failures"
log() { echo "$*" >> "$WORK/calls"; }
systemctl() { log "$1"; }
sleep() { :; }
c_ylw() { log warn; }
err() { :; }; health_why() { :; }; engine_label() { echo Xray; }
ingress_wanted() { [ "${WANTED:-1}" = 1 ]; }
service_healthy() {
    if [ -e "$INGRESS_FAILS" ]; then [ "${USERSPACE:-1}" = 1 ]; else [ "${KERNEL:-1}" = 1 ]; fi
}
SH
        fn_src ingress_retry restart_service _restart_healthy
        cat <<'SH'
: > "$CONFIG"; mkdir -p "$INGRESS_RUN"
calls() { rm -f "$WORK/calls"; restart_service; printf 'rc=%s ' "$?"; tr '\n' ' ' < "$WORK/calls"; }
[ "$(calls)" = "rc=0 restart " ] || exit 1
[ ! -e "$INGRESS_FAILS" ] || exit 1
[ "$(KERNEL=0 calls)" = "rc=0 restart restart warn " ] || exit 1
[ "$(cat "$INGRESS_FAILS")" = 3 ] || exit 1
[ "$(KERNEL=0 USERSPACE=0 calls)" = "rc=1 restart restart " ] || exit 1
[ ! -e "$INGRESS_FAILS" ] || exit 1
[ "$(WANTED=0 KERNEL=0 calls)" = "rc=1 restart " ] || exit 1
SH
    } > "$_kd/restart.sh"
    if WORK="$_kd" sh "$_kd/restart.sh"; then ok "a kernel path that fails its health check falls back"
    else bad "a kernel path that fails its health check falls back"; fi

    # The guard timer leaves a starting or stopping unit to its own hooks,
    # repairs the kernel path while the core runs, and removes it after.
    {
        cat <<'SH'
SERVICE_NAME=proxy-unifi; INGRESS_ACTIVE="$WORK/active"; INGRESS_FAILS="$WORK/fails"
log() { echo "$*" >> "$WORK/calls"; }
systemctl() { case "$1" in show) echo "ActiveState=$STATE" ;; restart) log restart ;; esac; }
ip() { [ "${LINKS:-1}" = 1 ]; }
current_engine() { echo "$ENG"; }
fw_lock() { log fw_lock; }
fw_unlock() { log fw_unlock; }
gw_routes_reconcile() { log "gw_routes_reconcile $1"; }
ingress_down() { log ingress_down; rm -f "$INGRESS_ACTIVE"; }
service_healthy() { [ "${HEALTHY:-1}" = 1 ]; }
_ingress_count_failure() { log count_failure; }
_ingress_rules_ok() { log rules_ok; [ "${RULES_OK:-1}" = 1 ]; }
_ingress_rules_add() { log rules_add; }
_ingress_rt_route() { :; }
SH
        fn_src ingress_active _unit_state fw_reconcile
        cat <<'SH'
calls() { rm -f "$WORK/calls"; fw_reconcile; { tr '\n' ' ' < "$WORK/calls"; } 2>/dev/null; }
ENG=xray
[ "$(STATE=activating calls)" = "" ] || exit 1
[ "$(STATE=deactivating calls)" = "" ] || exit 1
[ "$(STATE=active calls)" = "fw_unlock gw_routes_reconcile active " ] || exit 1
: > "$INGRESS_ACTIVE"
[ "$(STATE=activating calls)" = "" ] || exit 1
echo 2 > "$INGRESS_FAILS"
[ "$(STATE=active HEALTHY=0 calls)" = "fw_lock rules_ok gw_routes_reconcile active " ] || exit 1
[ -f "$INGRESS_FAILS" ] || exit 1      # not healthy: the failures still count
[ "$(STATE=active calls)" = "fw_lock rules_ok gw_routes_reconcile active " ] || exit 1
[ ! -e "$INGRESS_FAILS" ] || exit 1    # seen healthy: the count starts over
[ "$(STATE=active RULES_OK=0 calls)" = "fw_lock rules_ok rules_add gw_routes_reconcile active " ] || exit 1
[ "$(STATE=active LINKS=0 calls)" = "fw_lock count_failure gw_routes_reconcile inactive restart " ] || exit 1
[ "$(STATE= calls)" = "" ] || exit 1   # systemd did not answer: change nothing
[ -f "$INGRESS_ACTIVE" ] || exit 1
[ "$(STATE=failed calls)" = "ingress_down fw_unlock gw_routes_reconcile failed " ] || exit 1
ENG=singbox
[ "$(STATE=active calls)" = "fw_lock gw_routes_reconcile active " ] || exit 1
[ "$(STATE=inactive calls)" = "fw_unlock gw_routes_reconcile inactive " ] || exit 1
SH
    } > "$_kd/reconcile.sh"
    if WORK="$_kd" sh "$_kd/reconcile.sh"; then ok "guard reconciles by unit state"
    else bad "guard reconciles by unit state"; fi

    # bench line 3 finds the UniFi client by the peer key it dials.
    {
        cat <<'SH'
WG_DIR="$WORK"
have() { return 0; }
SH
        fn_src unifi_client_if
        cat <<'SH'
echo 'OURKEY=' > "$WORK/wg_public.key"
wg() { printf 'wgsrv1\tROAD=\nwgclt1\tOTHER=\nwgclt2\tOURKEY=\n'; }
[ "$(unifi_client_if)" = wgclt2 ] || exit 1
wg() { printf 'wgclt1\tOTHER=\n'; }
[ -z "$(unifi_client_if)" ] || exit 1
SH
    } > "$_kd/client.sh"
    if WORK="$_kd" sh "$_kd/client.sh"; then ok "bench finds the UniFi client interface"
    else bad "bench finds the UniFi client interface"; fi
    rm -rf "$_kd"

    if [ -n "$_sc_log" ]; then
        if wait "$_sc_pid"; then ok "shellcheck"
        else bad "shellcheck"; cat "$_sc_log"; fi
        rm -f "$_sc_log"
    fi
}

# -------------------------------------------------------------------------
# tier 2: parser tests (no network, no engine)
# -------------------------------------------------------------------------
# expect mkxray/mksingbox to ACCEPT (exit 0) or REJECT (exit !=0) a link, and
# never emit a Python traceback.
expect() {  # <gen> <link> <accept|reject> <name>
    out="$(python3 "$SRC/$1" --link "$2" --port 51821 --secret-key AAAA --peer-pubkey BBBB 2>&1)"; rc=$?
    if printf '%s' "$out" | grep -q 'Traceback'; then bad "$4 (traceback)"; return; fi
    if [ "$3" = accept ] && [ "$rc" = 0 ]; then ok "$4"
    elif [ "$3" = reject ] && [ "$rc" != 0 ]; then ok "$4"
    else bad "$4 (rc=$rc want $3)"; fi
}

ss_test_key() {  # byte length -> deterministic standard-base64 PSK
    python3 - "$1" <<'PY'
import base64,sys
size=int(sys.argv[1])
print(base64.b64encode(bytes((n % 251) + 1 for n in range(size))).decode())
PY
}

ss_test_link() {  # method password [query] -> SIP002 link
    python3 - "$1" "$2" "${3:-}" <<'PY'
import base64,sys
credentials=base64.urlsafe_b64encode((sys.argv[1]+":"+sys.argv[2]).encode()).decode().rstrip("=")
print("ss://%s@h:8388%s#SS2022" % (credentials,sys.argv[3]))
PY
}

parser_tests() {
    echo "== parsers =="
    if _routing_test="$(python3 "$ROOT/tests/test_profile_routing.py" 2>&1)"; then
        ok "provider routing preserves unrestricted inbound selectors"
    else
        bad "provider routing preserves unrestricted inbound selectors"
        printf '%s\n' "$_routing_test"
    fi
    if _context_test="$(python3 "$ROOT/tests/test_profile_context.py" 2>&1)"; then
        ok "provider routing rejects unreproducible entry-context selectors"
    else
        bad "provider routing rejects unreproducible entry-context selectors"
        printf '%s\n' "$_context_test"
    fi
    if _webhook_test="$(python3 "$ROOT/tests/test_profile_webhooks.py" 2>&1)"; then
        ok "provider routing cannot enable connection metadata webhooks"
    else
        bad "provider routing cannot enable connection metadata webhooks"
        printf '%s\n' "$_webhook_test"
    fi
    if _options_test="$(python3 "$ROOT/tests/test_share_link_options.py" 2>&1)"; then
        ok "share-link options map to what the cores support"
    else
        bad "share-link options map to what the cores support"
        printf '%s\n' "$_options_test"
    fi
    if _hosts_test="$(python3 "$ROOT/tests/test_subscription_hosts.py" 2>&1)"; then
        ok "subscription destination policy uses activation host normalization"
    else
        bad "subscription destination policy uses activation host normalization"
        printf '%s\n' "$_hosts_test"
    fi
    if _plugin_test="$(python3 "$ROOT/tests/test_plugin_options.py" 2>&1)"; then
        ok "SIP003 plugin options retain their URI-encoded path bytes"
    else
        bad "SIP003 plugin options retain their URI-encoded path bytes"
        printf '%s\n' "$_plugin_test"
    fi
    KEY=cvttX9u3nd7XD16gF4LJ09KjFZ0ZN4x9nk2TQePX5jk
    VM="vmess://$(printf '{"add":"h","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","net":"ws","tls":"tls","host":"h","path":"/w"}' | base64 | tr -d '\n')"
    SS16="$(ss_test_key 16)"; SS32="$(ss_test_key 32)"; SS15="$(ss_test_key 15)"
    SS22A128="$(ss_test_link 2022-blake3-aes-128-gcm "$SS16")"
    SS22A128_UNPADDED="$(ss_test_link 2022-blake3-aes-128-gcm "$(printf '%s' "$SS16" | tr -d '=')")"
    SS22A256="$(ss_test_link 2022-blake3-aes-256-gcm "$SS32")"
    SS22CHACHA="$(ss_test_link 2022-blake3-chacha20-poly1305 "$SS32")"
    SS22CHACHA_MULTI="$(ss_test_link 2022-blake3-chacha20-poly1305 "$SS32:$SS32")"
    SS22MULTI="$(ss_test_link 2022-blake3-aes-128-gcm "$SS16:$SS16")"
    SS22CHAIN="$(ss_test_link 2022-blake3-aes-256-gcm "$SS32:$SS32:$SS32")"
    SS22COMPAT="$(ss_test_link 2022-blake3-aes-128-gcm "$SS32")"
    # accepted forms
    expect mkxray.py "vless://u@h:443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=$KEY&sid=ab&sni=a&fp=chrome" accept "vless reality"
    expect mkxray.py "$VM" accept "vmess base64-json"
    expect mkxray.py "vmess://b831381d-6324-4d53-ad4f-8cda48b30811@h:443?type=ws&security=tls&path=%2Fw&host=a&sni=a" accept "vmess URI form"
    expect mkxray.py "trojan://pw@h:443?security=tls&sni=a" accept "trojan"
    expect mkxray.py "ss://$(printf 'aes-256-gcm:pw' | base64 | tr -d '\n')@h:8388" accept "ss plain"
    expect mkxray.py "ss://$(printf 'aes-256-gcm:pw@[2001:4860:4860::8888]:8388' | base64 | tr -d '\n')" accept "ss legacy IPv6"
    expect mkxray.py "vless://u@h:443?type=kcp&security=none" accept "mKCP plain"
    expect mksingbox.py "hysteria2://pw@h:443?sni=h" accept "hysteria2"
    expect mksingbox.py "hysteria2://pw@h:443?mport=4000-5000" accept "hysteria2 port hopping"
    expect mksingbox.py "hysteria2://pw@h:443?mport=5000-4000" reject "hysteria2 reversed port range"
    expect mksingbox.py "hysteria2://pw@h:443?hop-interval=30" reject "hysteria2 hop interval without hopping"
    expect mksingbox.py "tuic://b831381d-6324-4d53-ad4f-8cda48b30811:pw@h:443?sni=h" accept "tuic"
    expect mksingbox.py "ss://$(printf 'aes-256-gcm:pw' | base64 | tr -d '\n')@h:8388?plugin=obfs-local%3Bobfs%3Dhttp" accept "ss+obfs"
    expect mksingbox.py "$SS22A128" accept "SS2022 AES-128"
    expect mksingbox.py "$SS22A128_UNPADDED" accept "SS2022 unpadded key normalization"
    expect mksingbox.py "$SS22A256" accept "SS2022 AES-256"
    expect mksingbox.py "$SS22CHACHA" accept "SS2022 ChaCha20"
    expect mksingbox.py "$SS22MULTI" accept "SS2022 multi-user key"
    expect mksingbox.py "$SS22CHAIN" accept "SS2022 relay identity chain"
    expect mkxray.py "$SS22COMPAT" accept "SS2022 Xray 32-byte AES-128 compatibility"
    # rejected forms (security / removed transports / bad input)
    expect mkxray.py "vless://u@h:443?security=tls&allowInsecure=1&sni=a" reject "allowInsecure rejected"
    expect mkxray.py "vless://u@h:443?security=tls&type=quic&sni=a" reject "quic rejected"
    expect mkxray.py "vless://u@h:443?type=kcp&seed=x" reject "mKCP seed rejected"
    expect mkxray.py "vless://u@-evil:443?security=tls&sni=a" reject "leading-hyphen host"
    expect mkxray.py "vless://u@bad_name:443?security=tls&sni=a" reject "malformed domain host"
    expect mkxray.py "vless://u@h:notaport?security=tls&sni=a" reject "bad port"
    expect mkxray.py "ss://$(printf 'aes-256-gcm:pw@host:notaport' | base64 | tr -d '\n')" reject "ss legacy bad port"
    expect mkxray.py "naive+https://x@h:443" reject "unsupported scheme"
    expect mkxray.py "vless://u@h:443?security=tls&sni=a&unknownSemantic=x" reject "unknown query field rejected"
    expect mkxray.py "vless://u@h:443?security=tls&sni=a&sni=b" reject "duplicate query field rejected"
    expect mkxray.py "vless://u@h:443?security=tls&type=ws&net=tcp&sni=a" reject "conflicting query aliases rejected"
    expect mkxray.py "vless://u@h:443?security=tls&sni=a&allowInsecure=maybe" reject "invalid TLS boolean rejected"
    expect mkxray.py "vless://u@h:443?security=none&type=tcp&pbk=$KEY" reject "irrelevant security field rejected"
    expect mkxray.py "vless://u@h:443?security=tls&type=tcp&sni=a&authority=front.example" reject "irrelevant transport field rejected"
    expect mkxray.py "trojan://pw@h:443?security=tls&sni=a&flow=xtls-rprx-vision" reject "removed Trojan flow rejected"
    expect mkxray.py "vmess://u@h:443?flow=xtls-rprx-vision" reject "irrelevant VMess flow rejected"
    _unsafe_extra="$(python3 -c 'import json,urllib.parse; print(urllib.parse.quote(json.dumps({"downloadSettings":{"address":"127.0.0.1","port":80}})))')"
    expect mkxray.py "vless://u@h:443?security=tls&type=xhttp&sni=a&extra=$_unsafe_extra" reject "private XHTTP extra target rejected"
    _bad_vmess="$(printf '{"add":"h","port":443,"id":"u"}' | base64 | tr -d '\n' | sed 's/^/!/')"
    expect mkxray.py "vmess://$_bad_vmess" reject "invalid base64 characters rejected"
    expect mksingbox.py "hysteria2://pw@h:443?sni=h&obfs=salamander" reject "incomplete hysteria2 obfs rejected"
    expect mksingbox.py "hysteria2://pw@h:443?insecure=1" reject "sing-box TLS disable rejected"
    expect mksingbox.py "tuic://b831381d-6324-4d53-ad4f-8cda48b30811:pw@h:443?allowInsecure=true" reject "TUIC TLS disable rejected"
    expect mksingbox.py "tuic://b831381d-6324-4d53-ad4f-8cda48b30811:pw@h:443?sni=h&udp_over_stream=maybe" reject "invalid TUIC boolean rejected"
    expect mksingbox.py "$(ss_test_link 2022-blake3-aes-128-gcm "$SS15")" reject "SS2022 short key rejected"
    expect mkxray.py "$(ss_test_link 2022-blake3-aes-256-gcm "$SS16")" reject "SS2022 wrong AES-256 key rejected"
    expect mksingbox.py "$(ss_test_link 2022-blake3-chacha20-poly1305 'not_base64!')" reject "SS2022 invalid base64 rejected"
    expect mksingbox.py "$(ss_test_link 2022-blake3-aes-128-gcm "$SS16::$SS16")" reject "SS2022 empty identity key rejected"
    expect mksingbox.py "$SS22CHACHA_MULTI" reject "SS2022 ChaCha20 multi-user rejected"
    expect mksingbox.py "$(ss_test_link 2022-BLAKE3-AES-128-GCM "$SS16")" reject "SS2022 method case rejected"
    expect mkxray.py "$(ss_test_link 2022-blake3-aes-192-gcm "$SS16")" reject "unknown SS2022 method rejected"
    expect mksingbox.py "$SS22COMPAT" reject "SS2022 nonstandard key kept off sing-box"
    expect mksingbox.py "$(ss_test_link 2022-blake3-aes-128-gcm "$SS16" '?plugin=kcptun')" reject "SS2022 unsupported plugin rejected"

    # host injection: ESC byte must be rejected (no traceback)
    out="$(python3 "$SRC/mkxray.py" --link "$(printf 'vless://u@h\033[2Jx:443?security=tls&sni=a')" --port 51821 --secret-key AAAA --peer-pubkey BBBB 2>&1)" || true
    if printf '%s' "$out" | grep -qi 'control\|unsafe\|malformed'; then ok "ESC host rejected"; else bad "ESC host rejected"; fi

    py_case "current share-link fields preserved" "$SRC" <<'PY'
import sys,urllib.parse
sys.path.insert(0,sys.argv[1])
import mkxray,mksingbox
extra=urllib.parse.quote('{"scMaxEachPostBytes":1000000}',safe='')
fm=urllib.parse.quote('{"tcp":[{"type":"sudoku"}]}',safe='')
link="vless://u@h:443?security=tls&type=grpc&sni=a&authority=front.example&mode=multi&vcn=cert.example&pcs=abcd"
out,_,_=mkxray.parse_vless(link)
grpc=out["streamSettings"]["grpcSettings"]; tls=out["streamSettings"]["tlsSettings"]
assert grpc["authority"]=="front.example" and grpc["multiMode"] is True
assert tls["verifyPeerCertByName"]=="cert.example" and tls["pinnedPeerCertSha256"]=="abcd"
out,_,_=mkxray.parse_vless("vless://u@h:443?security=tls&type=xhttp&sni=a&extra="+extra+"&fm="+fm)
assert out["streamSettings"]["xhttpSettings"]["extra"]["scMaxEachPostBytes"]==1000000
assert out["streamSettings"]["finalmask"]["tcp"][0]["type"]=="sudoku"
out,_,_=mksingbox.parse_tuic("tuic://u:p@h:443?sni=h&network=tcp")
assert out["network"]=="tcp"
PY

    py_case "SS2022 strict classifier and key fuzz" "$SRC" <<'PY'
import base64,contextlib,io,random,string,sys
sys.path.insert(0,sys.argv[1])
import mkxray,mksingbox,proxylib
def key(size): return base64.b64encode(bytes((n % 251)+1 for n in range(size))).decode()
def link(method,password,query=""):
    credentials=base64.urlsafe_b64encode((method+":"+password).encode()).decode().rstrip("=")
    return "ss://%s@h:8388%s" % (credentials,query)
k16,k32=key(16),key(32)
standard=link("2022-blake3-aes-128-gcm",k16)
compat=link("2022-blake3-aes-128-gcm",k32)
assert mkxray.ss_info(standard)[0]=="singbox"
assert mkxray.ss_info(compat)[0]=="xray"
assert mkxray.ss_info(link("aes-256-gcm","password"))[0]=="xray"
assert mkxray.ss_info(link("aes-256-gcm","password","?plugin=obfs-local"))[0]=="singbox"
out,_,_=mksingbox.parse_ss(standard)
assert out["method"]=="2022-blake3-aes-128-gcm" and "multiplex" not in out
assert out["password"]==k16
with contextlib.redirect_stderr(io.StringIO()):
    try: mksingbox.parse_ss(compat); raise AssertionError("compat key reached sing-box")
    except SystemExit: pass
for method,size in proxylib.SS2022_KEY_BYTES.items():
    valid=key(size)
    assert proxylib.shadowsocks_2022_key_info(method,valid)==(True,"",False)
    multi=proxylib.shadowsocks_2022_key_info(method,valid+":"+valid)
    if method=="2022-blake3-chacha20-poly1305":
        assert multi[0] is True and "AES-GCM" in multi[1]
    else:
        assert multi==(True,"",False)
        assert proxylib.shadowsocks_2022_key_info(
            method,":".join([valid]*3))==(True,"",False)
        assert proxylib.shadowsocks_2022_key_info(
            method,":".join([valid]*proxylib.SS2022_MAX_KEYS))==(True,"",False)
        assert "1-%d" % proxylib.SS2022_MAX_KEYS in proxylib.shadowsocks_2022_key_info(
            method,":".join([valid]*(proxylib.SS2022_MAX_KEYS+1)))[1]
rng=random.Random(2022)
alphabet=string.ascii_letters+string.digits+"+/=_:-! \t"
for _ in range(20000):
    candidate="".join(rng.choice(alphabet) for _ in range(rng.randrange(0,100)))
    result=proxylib.shadowsocks_2022_key_info(
        "2022-blake3-aes-256-gcm",candidate,allow_xray_compat=False)
    assert len(result)==3 and result[0] is True and isinstance(result[1],str)
    if not result[1]:
        parts=candidate.split(":")
        assert 1<=len(parts)<=proxylib.SS2022_MAX_KEYS
        assert all(len(base64.b64decode(p+"="*(-len(p)%4),validate=True))==32 for p in parts)
PY

    # mksub: classification + safety (pure python)
    py_case "mksub parser corpus" "$SRC" <<'PY'
import sys, base64, json, gzip, contextlib, io, os, tempfile, types
sys.path.insert(0, sys.argv[1])
import mksub
def body(lines): return base64.b64encode(("\n".join(lines)).encode())
# good list (vless + hysteria2 + unsupported plugin)
cat = mksub.process_body(body([
  "vless://u@h:443#ok",
  "hysteria2://pw@h:443#hy",
  "ss://%s@h:8388?plugin=kcptun#x" % base64.b64encode(b"aes-256-gcm:pw").decode(),
]))
assert cat["schema"] == 2, cat
assert cat["meta"]["count"] == 3, cat
assert cat["meta"]["supported"] == 2, cat
assert cat["nodes"][2]["reason"] == "unsupported SIP003 plugin", cat
assert all(len(n["id"]) == 64 for n in cat["nodes"])
# SS2022 is identified separately, routed through sing-box, and kept distinct
# from legacy Shadowsocks during refresh matching.
k16 = base64.b64encode(bytes(range(16))).decode()
k32 = base64.b64encode(bytes(range(32))).decode()
def sslink(method,password,suffix=""):
    cred=base64.urlsafe_b64encode((method+":"+password).encode()).decode().rstrip("=")
    return "ss://%s@h:8388%s#Москва🎯" % (cred,suffix)
ss2022=mksub.node_from_link(sslink("2022-blake3-aes-128-gcm",k16))
assert ss2022["recognized"] and ss2022["engine"]=="singbox" and ss2022["variant"]=="2022", ss2022
assert mksub._selection_meta(ss2022)["scheme"]=="ss2022"
chain=mksub.node_from_link(sslink("2022-blake3-aes-256-gcm",":".join([k32]*3)))
assert chain["recognized"] and chain["engine"]=="singbox" and chain["variant"]=="2022", chain
chacha_multi=mksub.node_from_link(
    sslink("2022-blake3-chacha20-poly1305",k32+":"+k32))
assert not chacha_multi["recognized"] and "AES-GCM" in chacha_multi["reason"], chacha_multi
legacy=mksub.node_from_link(sslink("aes-256-gcm","password"))
assert legacy["engine"]=="xray" and mksub._selection_meta(legacy)["scheme"]=="ss"
compat=mksub.node_from_link(sslink("2022-blake3-aes-128-gcm",k32))
assert compat["recognized"] and compat["engine"]=="xray" and "compatibility" in compat["reason"], compat
bad=mksub.node_from_link(sslink("2022-blake3-aes-256-gcm",k16))
assert not bad["recognized"] and "32 bytes" in bad["reason"], bad
uot=mksub.node_from_link(sslink("2022-blake3-aes-128-gcm",k16,"?uot=1"))
assert uot["recognized"], uot
unknown=mksub.node_from_link(sslink("2022-blake3-aes-128-gcm",k16,"?foo=1"))
assert not unknown["recognized"] and "query parameter" in unknown["reason"], unknown
with tempfile.TemporaryDirectory() as directory:
    path=os.path.join(directory,"catalog.json")
    ss2022["n"]=1
    json.dump({"schema":mksub.SCHEMA_VERSION,"meta":{},"nodes":[ss2022]},open(path,"w"))
    output=io.StringIO()
    with contextlib.redirect_stdout(output):
        mksub.cmd_render(types.SimpleNamespace(file=path,selected=""))
    assert "ss2022" in output.getvalue() and "Москва🎯" in output.getvalue(), output.getvalue()
    active_path=os.path.join(directory,"active-link")
    open(active_path,"w").write(ss2022["link"])
    old_meta=mksub._selection_meta(ss2022); old_meta["scheme"]="ss"
    migrated=mksub._migrate_selection_scheme(old_meta,active_path)
    assert migrated["scheme"]=="ss2022"
    old_meta_path=os.path.join(directory,"old-selection.json")
    json.dump(old_meta,open(old_meta_path,"w"))
    rotated_key=base64.b64encode(bytes(range(1,17))).decode()
    rotated=mksub.node_from_link(sslink("2022-blake3-aes-128-gcm",rotated_key))
    rotated["n"]=1
    json.dump({"schema":mksub.SCHEMA_VERSION,"meta":{},"nodes":[rotated]},open(path,"w"))
    refreshed_meta=os.path.join(directory,"refreshed-selection.json")
    output=io.StringIO()
    with contextlib.redirect_stdout(output):
        mksub.cmd_match(types.SimpleNamespace(
            file=path,selection_file=old_meta_path,meta_file=refreshed_meta,
            active_link_file=active_path))
    assert output.getvalue().startswith("1\t%s\t" % rotated["id"]), output.getvalue()
    assert json.load(open(refreshed_meta))["scheme"]=="ss2022"
    open(active_path,"w").write(legacy["link"])
    assert mksub._migrate_selection_scheme(old_meta,active_path)["scheme"]=="ss"
# uppercase scheme normalized
n = mksub.node_from_link("VLESS://u@h:443#x"); assert n["link"].startswith("vless://"), n
# URI-form VMess labels and legacy VMess identity are parsed without duplicate
# base64/JSON work; provider labels are part of subscription row identity.
n = mksub.node_from_link("vmess://u@h:443#Москва🎯"); assert n["label"] == "Москва🎯", n
vm1 = {"v":"2","ps":"old","add":"public.example","port":443,"id":"u"}
vm2 = {"id":"u","port":443,"add":"public.example","ps":"new","v":"2"}
vl1 = "vmess://" + base64.b64encode(json.dumps(vm1).encode()).decode()
vl2 = "vmess://" + base64.b64encode(json.dumps(vm2).encode()).decode()
assert mksub.node_from_link(vl1)["id"] != mksub.node_from_link(vl2)["id"]
same_server = [
  "ss://%s@max.ru:1234#%s" % (
      base64.b64encode(b"aes-256-gcm:pw").decode(),
      label)
  for label in ("DE", "NL", "US", "FR", "PL", "TR", "JP", "GB")
]
cat_same = mksub.process_body(body(same_server))
assert cat_same["meta"]["count"] == 8, cat_same
assert len({n["id"] for n in cat_same["nodes"]}) == 8
mojibake_de = bytes.fromhex("f09f87a9f09f87aa").decode("latin-1") + "⭐ VPN | Германия ♾️"
assert mksub.clean(mojibake_de, 80).startswith("🇩🇪⭐"), mksub.clean(mojibake_de, 80)
mojibake_de = bytes.fromhex("f09f87a9f09f87aa").decode("cp1252") + "⭐ VPN | Германия ♾️"
assert mksub.clean(mojibake_de, 80).startswith("🇩🇪⭐"), mksub.clean(mojibake_de, 80)
# control bytes / oversize / dup dropped
assert mksub.node_from_link("vless://u@h:443\x00evil") is None
assert mksub.node_from_link("vless://u@h:443?x=" + "a"*9000) is None
assert mksub.node_from_link("vless://u@h:443#" + "🎯"*3000) is None
bad_encoded = body(["vless://u@h:443"]).decode()
try:
    mksub.process_body((bad_encoded[:4] + "!" + bad_encoded[4:]).encode())
    raise AssertionError("accepted injected non-base64 character")
except SystemExit:
    pass
# label sanitization: ANSI dropped, Unicode/emoji preserved
got = mksub.clean("Ru \x1b[31mX")
assert got == "Ru X", got
assert mksub.clean("left\ud800right", 40) == "leftright"
assert mksub.clean("Нидерланды 🇳🇱", 40) == "Нидерланды 🇳🇱"
assert mksub.clean("🇩🇪🎯 Автовыбор | Германия", 80) == "🇩🇪🎯 Автовыбор | Германия"
assert mksub.clean("🇺🇸 США", 40) == "🇺🇸 США"
assert mksub.clean("München España Montréal", 80) == "München España Montréal"
full = "🇩🇪🎯".encode("utf-8").decode("latin-1") + " Автовыбор"     # full mojibake
assert "🇩🇪🎯" in mksub.clean(full, 80), mksub.clean(full, 80)
old_safe = os.environ.get("PROXY_UNIFI_TERMINAL_SAFE_EMOJI")
os.environ["PROXY_UNIFI_TERMINAL_SAFE_EMOJI"] = "1"
try:
    assert mksub.clean("🇩🇪🛜 Москва", 80) == "[DE] Wi-Fi Москва"
    assert mksub.clean("🇺🇸⭐ VPN | США", 80) == "[US] ⭐ VPN | США"
finally:
    if old_safe is None:
        os.environ.pop("PROXY_UNIFI_TERMINAL_SAFE_EMOJI", None)
    else:
        os.environ["PROXY_UNIFI_TERMINAL_SAFE_EMOJI"] = old_safe
assert mksub.clean("日本 经由", 40) == "日本 经由"                     # CJK kept
assert mksub.clean("plain ascii", 40) == "plain ascii"
# compressed output is capped after inflation, not only before it
try:
    mksub._decompress_limited(gzip.compress(b"x"*(mksub.MAX_BYTES+1)),"gzip")
    raise AssertionError("accepted decompression bomb")
except SystemExit:
    pass
# empty / html / no-outbounds-json bodies rejected
for b in [b"", base64.b64encode(b"nothing here"), b"<html></html>", base64.b64encode(b'{"x":1}')]:
    try:
        mksub.process_body(b); raise AssertionError("accepted bad body")
    except SystemExit:
        pass
# JSON balancer profile feed (Remnawave/Happ) parses into selectable pool nodes
prof = {"remarks": "DE Auto", "inbounds": [{"tag": "socks", "protocol": "socks", "settings": {}}], "outbounds": [
            {"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{"address": "a.example.com", "port": 443}]}},
            {"protocol": "vless", "tag": "proxy-2", "settings": {"vnext": [{"address": "b.example.com", "port": 443}]}},
            {"protocol": "blackhole", "tag": "block"}],
        "routing": {"balancers": [{"tag": "B", "selector": ["proxy"], "strategy": {"type": "leastLoad"}}],
                    "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "B"}]}}
pcat = mksub.process_body(json.dumps([prof]).encode())
assert pcat["meta"]["format"] == "json" and pcat["meta"]["count"] == 1, pcat
pn = pcat["nodes"][0]
assert pn["kind"] == "pool" and pn["recognized"] and pn["members"] == 2 and pn["strategy"] == "leastLoad", pn
assert json.loads(pn["profile"])["remarks"] == "DE Auto"
# Profiles written for apps that open more inbounds stay selectable.
multi = json.loads(json.dumps(prof)); multi["remarks"] = "DE Apps"
multi["inbounds"] += [{"tag": "http", "protocol": "http"}, {"tag": "api", "protocol": "dokodemo-door"}]
multi["routing"]["rules"] = [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
                             {"type": "field", "inboundTag": ["socks", "http"], "balancerTag": "B"}]
mn = mksub.process_body(json.dumps([multi]).encode())["nodes"][0]
assert mn["recognized"] and not mn["reason"] and mn["members"] == 2, mn
# A catalog saved by an earlier version, which rejected such profiles, shows
# and selects them without a refresh.
stale = dict(mn, recognized=False, members=0, server="profile",
             reason="profile routing references an inbound removed by the WireGuard overlay")
with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, "catalog")
    json.dump({"schema": mksub.SCHEMA_VERSION, "meta": {"count": 1, "supported": 0}, "nodes": [stale]},
              open(path, "w"))
    node = mksub._load(path)["nodes"][0]
    assert node["recognized"] and not node["reason"] and node["server"] == "2 nodes, leastLoad", node
same_a = dict(prof); same_a["remarks"] = "⬆️ Автовыбор по алгоритму ⬆️"
same_b = json.loads(json.dumps(same_a, sort_keys=True))
same_cat = mksub.process_body(json.dumps([same_a, same_b]).encode())
assert same_cat["meta"]["count"] == 1, same_cat
same_b["remarks"] = "⬇️ Выбор ближайшего города ⬇️"
same_cat = mksub.process_body(json.dumps([same_a, same_b]).encode())
assert same_cat["meta"]["count"] == 2, same_cat
assert len({node["id"] for node in same_cat["nodes"]}) == 2
# Some providers wrap a full Xray JSON profile inside an ss:// row. The catalog
# must expose that row as a JSON pool, not as an ordinary Shadowsocks link.
encoded_prof = base64.urlsafe_b64encode(json.dumps(prof).encode()).decode().rstrip("=")
wrapped = "ss://%s@max.ru:1234#%s" % (encoded_prof, mojibake_de)
wn = mksub.node_from_link(wrapped)
assert wn["kind"] == "pool" and wn["scheme"] == "json" and wn["members"] == 2, wn
assert wn["engine"] == "xraypool" and json.loads(wn["profile"])["remarks"] == "DE Auto"
wcat = mksub.process_body(body([wrapped]))
assert wcat["meta"]["format"] == "links" and wcat["nodes"][0]["kind"] == "pool", wcat
with contextlib.redirect_stdout(io.StringIO()) as output:
    with tempfile.TemporaryDirectory() as tmp:
        catalog=os.path.join(tmp,"wrapped-catalog")
        with open(catalog,"w") as f: json.dump(wcat,f)
        mksub.cmd_render(types.SimpleNamespace(file=catalog,selected=""))
rendered = output.getvalue()
assert "json" in rendered and "🇩🇪⭐" in rendered, rendered
# Selection extraction loads the catalog once and emits metadata + payload.
with tempfile.TemporaryDirectory() as tmp:
    catalog=os.path.join(tmp,"catalog"); meta=os.path.join(tmp,"meta"); payload=os.path.join(tmp,"payload")
    with open(catalog,"w") as output: json.dump(pcat,output)
    args=types.SimpleNamespace(file=catalog,index=1,meta_file=meta,payload_file=payload)
    with contextlib.redirect_stdout(io.StringIO()) as output: mksub.cmd_extract(args)
    assert output.getvalue().split("\t")[:2] == [pn["id"],"1"]
    with open(meta) as source: assert json.load(source)["id"] == pn["id"]
    with open(payload) as source: assert json.load(source)["remarks"] == "DE Auto"
    assert oct(os.stat(meta).st_mode & 0o777) == "0o600"
    assert oct(os.stat(payload).st_mode & 0o777) == "0o600"
    assert not [name for name in os.listdir(tmp) if name.startswith(".write.")]
    refreshed=os.path.join(tmp,"refreshed")
    args=types.SimpleNamespace(file=catalog,selection_file=meta,meta_file=refreshed)
    with contextlib.redirect_stdout(io.StringIO()) as output: mksub.cmd_match(args)
    assert output.getvalue().split("\t")[:2] == ["1",pn["id"]]
    with open(refreshed) as source: assert json.load(source)["id"] == pn["id"]
    try:
        args=types.SimpleNamespace(file=catalog,selection_file=meta,meta_file=tmp)
        with contextlib.redirect_stdout(io.StringIO()): mksub.cmd_match(args)
        raise AssertionError("accepted unwritable metadata target")
    except SystemExit as e:
        assert e.code == 2
# a 0.0.0.0 placeholder profile (App-not-supported / device-limit) is rejected
ph = {"remarks": "App not supported", "outbounds": [
          {"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{"address": "0.0.0.0", "port": 1}]}}]}
try:
    mksub.process_body(json.dumps([ph]).encode()); raise AssertionError("accepted placeholder")
except SystemExit:
    pass
# a 0.0.0.0 placeholder LINK is also flagged unsupported
assert mksub.node_from_link("vless://u@0.0.0.0:1#x")["recognized"] is False
# private subscription destinations are not activatable by default
assert mksub.node_from_link("vless://u@192.168.1.1:443#x")["recognized"] is False
# private targets in legacy encoded formats must not bypass the same policy
vm_private = "vmess://" + base64.b64encode(json.dumps({"add":"192.168.1.2","port":443,"id":"u"}).encode()).decode()
ss_private = "ss://" + base64.b64encode(b"aes-256-gcm:pw@192.168.1.3:8388").decode()
assert mksub.node_from_link(vm_private)["recognized"] is False
assert mksub.node_from_link(ss_private)["recognized"] is False
# Historical numeric IPv4 spellings must not bypass the shared non-public-target guard.
for host in ("2130706433", "0x7f000001", "0177.0.0.1", "127.1", "0x7f.1", "127.0.1", "017700000001", "10.0x10.1"):
    assert mksub.node_from_link("vless://u@%s:443#x" % host)["recognized"] is False, host
assert mksub.node_from_link("vless://u@134744072:443#x")["recognized"] is True   # 8.8.8.8
# Xray Trojan/SS profile shapes use settings.servers and must classify correctly
for proto in ("trojan", "shadowsocks"):
    shape={"inbounds":[{"protocol":"socks","settings":{}}],"outbounds":[{"protocol":proto,"tag":"proxy","settings":{"servers":[{"address":"public.example","port":443}]}}]}
    assert mksub._classify_profile(shape)[0] is True, (proto,mksub._classify_profile(shape))
# Current direct settings.address shape is also classified and safety-checked.
http_shape={"inbounds":[{"protocol":"socks","settings":{}}],"outbounds":[{"protocol":"http","tag":"proxy","settings":{"address":"public.example","port":3128}}]}
assert mksub._classify_profile(http_shape)[0] is True
# JSON profile key ordering does not change identity, but provider remarks do.
p1=dict(prof); p1["remarks"]="one"
p2=json.loads(json.dumps(p1,sort_keys=True))
c1=mksub.process_body(json.dumps([p1]).encode())["nodes"][0]["id"]
c2=mksub.process_body(json.dumps([p2]).encode())["nodes"][0]["id"]
assert c1==c2,(c1,c2)
p2["remarks"]="two"
c3=mksub.process_body(json.dumps([p2]).encode())["nodes"][0]["id"]
assert c1!=c3,(c1,c3)
# malformed shapes are rejected cleanly, never traversed into a TypeError
badshape=json.loads(json.dumps(prof)); badshape["routing"]["rules"]=None
assert mksub._classify_profile(badshape)[0] is False
# CGNAT blocked by SSRF guard
import socket
g = socket.getaddrinfo
socket.getaddrinfo = lambda *a, **k: [(2,1,6,"",("100.64.0.1",443))]
try:
    mksub._public_ips("x", __import__("time").monotonic() + 5); raise AssertionError("CGNAT allowed")
except SystemExit:
    pass
finally:
    socket.getaddrinfo = g
# request/header ambiguities are rejected before any network operation
for bad_url in ("http://example.com/sub", "https://u:p@example.com/sub",
                "https://example.com/sub#fragment", "https://example.com/\r\nX: y"):
    try:
        mksub._validate_fetch_url(bad_url); raise AssertionError("accepted bad URL")
    except SystemExit:
        pass
assert mksub._validate_header_value("proxy-unifi/1.0", "User-Agent", 120) == "proxy-unifi/1.0"
for bad_header in ("bad\r\nX: y", "emoji-\U0001f600", "\u043a\u0438\u0440\u0438\u043b\u043b\u0438\u0446\u0430"):
    try:
        mksub._validate_header_value(bad_header, "User-Agent", 120)
        raise AssertionError("accepted bad header")
    except SystemExit:
        pass
PY

    # Several subscriptions: the provider's title names one, a stored selection
    # finds its node again after a refresh, a node can be extracted by id, node
    # lists show fallback pool priorities, and one line summarizes each folder.
    py_case "mksub: title, matcher, extract by id, pool marks, summary" "$SRC" <<'PY'
import base64, contextlib, io, json, os, sys, tempfile
sys.path.insert(0, sys.argv[1])
import mksub
links = "\n".join([
    "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example.com:443?security=tls&type=tcp#DE",
    "trojan://secret@b.example.com:443?security=tls#NL"]).encode()
title = "base64:" + base64.b64encode("Провайдер A".encode()).decode()
cat = mksub.process_body(links, {"profile-title": title})
assert cat["meta"]["title"] == "Провайдер A", cat["meta"]
assert mksub.process_body(links, {"profile-title": "Plain"})["meta"]["title"] == "Plain"
de, nl = cat["nodes"]
assert mksub.match_node(cat, mksub._selection_meta(nl))[0]["id"] == nl["id"]
moved = dict(mksub._selection_meta(de), id="0" * 64)
assert mksub.match_node(cat, moved)[0]["id"] == de["id"]
assert mksub.match_node(cat, dict(moved, label="gone", server="x:1")) is None
with tempfile.TemporaryDirectory() as tmp:
    sub = os.path.join(tmp, "1"); os.makedirs(sub)
    path = os.path.join(sub, "catalog.json"); json.dump(cat, open(path, "w"))
    meta, payload = os.path.join(tmp, "m"), os.path.join(tmp, "p")
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        mksub.cmd_extract(type("A", (), dict(file=path, index=0, id=nl["id"],
                                              meta_file=meta, payload_file=payload))())
    assert out.getvalue().split("\t")[0] == nl["id"] and open(payload).read().startswith("trojan://")
    pool = os.path.join(tmp, "fallback.json")
    json.dump({"schema": 1, "nodes": [
        {"sub": "2", "meta": mksub._selection_meta(de), "missing": False},
        {"sub": "1", "meta": mksub._selection_meta(nl), "missing": False}]}, open(pool, "w"))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        mksub.cmd_render(type("A", (), dict(file=path, selected=de["id"], pool=pool, sub="1"))())
    rows = out.getvalue().splitlines()
    assert rows[0].startswith("  1. [*]    "), rows               # DE: active; its pool entry is sub 2's
    assert rows[1].startswith("  2. [ ]  2 "), rows               # NL: pool priority 2
    open(os.path.join(sub, "url.txt"), "w").write("https://x.example/s")
    open(os.path.join(sub, "name"), "w").write("Provider A")
    open(os.path.join(sub, "status"), "w").write("fail 1760000000 timeout")
    os.makedirs(os.path.join(tmp, "7"))                            # no url.txt: not a subscription
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        mksub.cmd_subs(type("A", (), dict(dir=tmp))())
    lines = out.getvalue().splitlines()
    assert len(lines) == 1 and lines[0].startswith("1\t"), lines
    assert "Provider A" in lines[0] and "2 nodes" in lines[0] and "refresh failed" in lines[0], lines
PY

    # The fallback pool: ordered subscription nodes, no duplicates or unsupported
    # ones, refresh re-matching that marks vanished nodes missing, mode 600.
    py_case "mkfallback: pool add/order/remove/rematch/drop" "$SRC" <<'PY'
import json, os, subprocess, sys, tempfile
src = sys.argv[1]; sys.path.insert(0, src)
import mksub
def cli(*args):
    return subprocess.run([sys.executable, os.path.join(src, "mkfallback.py")] + list(args),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
links = "\n".join(["vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example.com:443?security=tls&type=tcp#DE",
                   "trojan://secret@b.example.com:443?security=tls#NL",
                   "vless://b831381d-6324-4d53-ad4f-8cda48b30811@0.0.0.0:443?security=tls&type=tcp#bad"]).encode()
with tempfile.TemporaryDirectory() as tmp:
    catf, pool = os.path.join(tmp, "catalog.json"), os.path.join(tmp, "fallback.json")
    cat = mksub.process_body(links); json.dump(cat, open(catf, "w"))
    assert cli("add", "--pool", pool, "--sub", "1", "--catalog", catf, "--index", "2").returncode == 0
    r = cli("add", "--pool", pool, "--sub", "1", "--catalog", catf, "--index", "1", "--position", "1")
    assert r.returncode == 0, r.stderr
    dup = cli("add", "--pool", pool, "--sub", "1", "--catalog", catf, "--index", "1")
    assert dup.returncode != 0 and "already in the pool" in dup.stderr, dup.stderr
    bad = cli("add", "--pool", pool, "--sub", "1", "--catalog", catf, "--index", "3")
    assert bad.returncode != 0 and "not supported" in bad.stderr, bad.stderr
    assert cli("add", "--pool", pool, "--sub", "1", "--catalog", catf, "--index", "9").returncode != 0
    assert cli("add", "--pool", pool, "--sub", "x", "--catalog", catf, "--index", "1").returncode != 0
    assert oct(os.stat(pool).st_mode & 0o777) == "0o600"
    assert [n["meta"]["label"] for n in json.load(open(pool))["nodes"]] == ["DE", "NL"]
    assert cli("order", "--pool", pool, "2", "1").returncode == 0
    assert [n["meta"]["label"] for n in json.load(open(pool))["nodes"]] == ["NL", "DE"]
    assert cli("order", "--pool", pool, "1", "1").returncode != 0
    # NL disappears from the catalog -> missing; comes back -> matched again
    json.dump(dict(cat, nodes=[cat["nodes"][0]]), open(catf, "w"))
    assert cli("rematch", "--pool", pool, "--sub", "1", "--catalog", catf).returncode == 0
    assert [n["missing"] for n in json.load(open(pool))["nodes"]] == [True, False]
    assert cli("count", "--pool", pool).stdout.split() == ["1", "2"]
    json.dump(cat, open(catf, "w"))
    assert cli("rematch", "--pool", pool, "--sub", "1", "--catalog", catf).returncode == 0
    assert [n["missing"] for n in json.load(open(pool))["nodes"]] == [False, False]
    # another subscription's refresh leaves these entries alone
    json.dump(dict(cat, nodes=[]), open(catf, "w"))
    assert cli("rematch", "--pool", pool, "--sub", "2", "--catalog", catf).returncode == 0
    assert [n["missing"] for n in json.load(open(pool))["nodes"]] == [False, False]
    r = cli("remove", "--pool", pool, "--position", "1")
    assert r.returncode == 0 and r.stdout == "", r
    assert cli("remove", "--pool", pool, "--position", "5").returncode != 0
    assert cli("drop-sub", "--pool", pool, "--sub", "1").stdout.strip() == "0"
    json.dump({"schema": 1, "nodes": [{"sub": "x", "meta": {}}]}, open(pool, "w"))
    assert cli("count", "--pool", pool).returncode != 0          # malformed file is refused
    assert cli("count", "--pool", os.path.join(tmp, "absent")).stdout.split() == ["0", "0"]
PY

    # The watchdog's decisions for one run, with scripted check results: offline
    # only after FB_DOWN failures, the first candidate that answers, staying put
    # when none does, returning only after FB_UP good checks, and never leaving a
    # working node for one while a higher-priority one is recovering too.
    py_case "mkfallback: watchdog decisions" "$SRC" <<'PY'
import os, sys, tempfile
sys.path.insert(0, sys.argv[1])
import mkfallback as fb
def entry(i):
    return {"sub": "1", "meta": {"id": ("%x" % i) * 64, "label": "n%d" % i, "kind": "link",
                                 "scheme": "vless", "server": "s"}, "missing": False}
pool = [entry(i) for i in (1, 2, 3)]
def key(i):
    return "1:" + ("%x" % (i + 1)) * 64
def world(up, applied):
    def probe(i, kind):
        return (True, 50, "") if up[i] else (False, 0, "timeout")
    def apply(i, reason):
        applied.append((i, reason))
        return (True, "")
    return probe, apply
cfg = {"down": 3, "up": 2, "ret": True}
active = ("1", pool[0]["meta"]["id"])
on3 = ("1", pool[2]["meta"]["id"])
# offline only after 3 failed runs, then the first candidate that answers (#2 is down too)
state, applied = fb.load_state("/nonexistent"), []
probe, apply = world([False, False, True], applied)
for _ in range(2):
    fb.run_once(pool, state, active, cfg, probe, apply, 0)
assert applied == [] and state["nodes"][key(0)]["fails"] == 2, (applied, state)
fb.run_once(pool, state, active, cfg, probe, apply, 0)
assert [a[0] for a in applied] == [2] and "#1" in applied[0][1], applied
# everything down: stay, and say so
state, applied = fb.load_state("/nonexistent"), []
probe, apply = world([False, False, False], applied)
for _ in range(3):
    fb.run_once(pool, state, active, cfg, probe, apply, 0)
assert applied == [] and "no pool node online" in state["note"], state
# return: on #3, #1 back; one return check per run in turn (#1, #2, #1): back after 2 good checks of #1
state, applied = fb.load_state("/nonexistent"), []
probe, apply = world([True, False, True], applied)
for _ in range(3):
    fb.run_once(pool, state, on3, cfg, probe, apply, 0)
assert [a[0] for a in applied] == [0], (applied, state)
# the run that returns judged the tunnel of the core it replaced: not kept
state, applied = fb.load_state("/nonexistent"), []
probe, apply = world([True, False, True], applied)
def live_down(i, kind):
    return (False, 0, "timeout") if kind == "live" else probe(i, kind)
for _ in range(3):
    fb.run_once(pool, state, on3, cfg, live_down, apply, 0)
assert [a[0] for a in applied] == [0] and state["tunnel"] == "ok", (applied, state)
# a recovering higher entry holds back a lower one that is already online
state, applied = fb.load_state("/nonexistent"), []
state["nodes"][key(0)] = {"fails": 0, "oks": 1, "at": 0, "ms": 0, "err": ""}
state["nodes"][key(1)] = {"fails": 0, "oks": 5, "at": 0, "ms": 0, "err": ""}
state["rot"] = 1                                  # this run's return check is #2
probe, apply = world([True, True, True], applied)
fb.run_once(pool, state, on3, cfg, probe, apply, 0)
assert applied == [], applied
# no return when FB_RETURN is off
state, applied = fb.load_state("/nonexistent"), []
probe, apply = world([True, True, True], applied)
for _ in range(5):
    fb.run_once(pool, state, on3, dict(cfg, ret=False), probe, apply, 0)
assert applied == [], applied
# the live check fails but the node answers through a test core: no failure, tunnel flagged
state, applied, kinds = fb.load_state("/nonexistent"), [], []
def probe_live_down(i, kind):
    kinds.append(kind)
    return (kind == "core", 9, "" if kind == "core" else "timeout")
for _ in range(4):
    fb.run_once(pool, state, active, cfg, probe_live_down, lambda i, r: (applied.append(i), (True, ""))[1], 0)
assert applied == [] and state["tunnel"] == "failing" and state["nodes"][key(0)]["fails"] == 0, state
assert kinds[:2] == ["live", "core"], kinds
# no UniFi client interface: the test core decides, and nothing is flagged
state = fb.load_state("/nonexistent")
fb.run_once(pool, state, active, cfg, lambda i, k: (k == "core", 9, "nolive" if k == "live" else ""),
            lambda i, r: (True, ""), 0)
assert state["tunnel"] == "ok", state
# the active node is not in the pool: the highest-priority entry that answers, right away
state, applied = fb.load_state("/nonexistent"), []
probe, apply = world([False, True, True], applied)
fb.run_once(pool, state, ("9", "f" * 64), cfg, probe, apply, 0)
assert [a[0] for a in applied] == [1], applied
# a switch that cannot be applied counts as offline and the next candidate is tried
state, applied = fb.load_state("/nonexistent"), []
def apply_fail_first(i, reason):
    applied.append(i)
    return (i != 1, "test failed")
probe, _ = world([False, True, True], [])
for _ in range(3):
    fb.run_once(pool, state, active, cfg, probe, apply_fail_first, 0)
assert applied == [1, 2], applied
# a missing entry is skipped; fewer than 2 usable entries means no run at all
state, applied = fb.load_state("/nonexistent"), []
gone = [entry(1), dict(entry(2), missing=True)]
probe, apply = world([False, True], applied)
for _ in range(3):
    fb.run_once(gone, state, ("1", gone[0]["meta"]["id"]), cfg, probe, apply, 0)
assert applied == [] and state["nodes"] == {}, state
with tempfile.TemporaryDirectory() as tmp:
    bad = os.path.join(tmp, "s")
    open(bad, "w").write("{oops")
    assert fb.load_state(bad)["nodes"] == {}
PY

    # Going back to a higher entry takes good checks made now: never one this
    # run did not check, nor a streak from while return was off (fallback off
    # clears the counters in the CLI). Thresholds below 1 would switch on every run.
    py_case "mkfallback: return needs fresh checks" "$SRC" <<'PY'
import contextlib, io, os, subprocess, sys
sys.path.insert(0, sys.argv[1])
import mkfallback as fb
def entry(i):
    return {"sub": "1", "meta": {"id": ("%x" % i) * 64, "label": "n%d" % i, "kind": "link",
                                 "scheme": "vless", "server": "s"}, "missing": False}
pool = [entry(i) for i in (1, 2, 3)]
key = lambda i: "1:" + ("%x" % (i + 1)) * 64
on3 = ("1", pool[2]["meta"]["id"])
up = [True, False, True]
probe = lambda i, kind: (True, 50, "") if up[i] else (False, 0, "timeout")
cfg = {"down": 3, "up": 2, "ret": True}
# #1's streak is old; this run checks #2 (down): no switch to the unchecked #1
state, applied = fb.load_state("/nonexistent"), []
state["nodes"][key(0)] = {"fails": 0, "oks": 5, "at": 1000, "ms": 9, "err": ""}
state["rot"] = 1
fb.run_once(pool, state, on3, cfg, probe, lambda i, r: (applied.append(i), (True, ""))[1], 1060)
assert applied == [], applied
# with return off nothing above is checked: a streak from before does not count later
state, applied = fb.load_state("/nonexistent"), []
state["nodes"][key(0)] = {"fails": 0, "oks": 1, "at": 1000, "ms": 9, "err": ""}
fb.run_once(pool, state, on3, dict(cfg, ret=False), probe, lambda i, r: (applied.append(i), (True, ""))[1], 1060)
fb.run_once(pool, state, on3, cfg, probe, lambda i, r: (applied.append(i), (True, ""))[1], 1120)
assert applied == [] and state["nodes"][key(0)]["oks"] == 1, (applied, state)
# consecutive checks (one return check per run in turn, #1 then #2) still add up
state, applied = fb.load_state("/nonexistent"), []
for n in range(3):
    fb.run_once(pool, state, on3, cfg, probe, lambda i, r: (applied.append(i), (True, ""))[1], 1000 + 60 * n)
assert applied == [0], (applied, state)
for bad in (["--down", "0"], ["--up", "0"], ["--timeout", "0"], ["--down", "-1"]):
    args = dict(zip(["--down", "--up", "--timeout"], ["3", "2", "5"]))
    args.update(dict([bad]))
    run = subprocess.run([sys.executable, os.path.join(sys.argv[1], "mkfallback.py"), "run",
                          "--pool", "/nonexistent", "--state", "/nonexistent", "--last", "/nonexistent",
                          "--selected", "/nonexistent", "--cli", "/bin/false", "--return", "on"]
                         + [x for kv in args.items() for x in kv],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    assert run.returncode == 2 and "at least 1" in run.stderr, (bad, run.returncode, run.stderr)
PY

    # A switch the CLI refuses as stale (the user acted during the run) ends the
    # run: no other candidate is tried and no switch is recorded.
    py_case "mkfallback: a stale switch ends the run" "$SRC" <<'PY'
import json, os, subprocess, sys, tempfile
src = sys.argv[1]; sys.path.insert(0, src)
import mkfallback as fb
with tempfile.TemporaryDirectory() as tmp:
    pool = os.path.join(tmp, "fallback.json")
    fb.save_pool(pool, [{"sub": "1", "meta": {"id": c * 64, "label": c, "kind": "link", "scheme": "vless",
                                             "server": "s"}, "missing": False} for c in "ab"])
    cli = os.path.join(tmp, "cli")
    with open(cli, "w") as fh:
        fh.write('#!/bin/sh\ncase "$1" in _fallback-probe) echo "ok 9" ;;\n'
                 '_fallback-apply) echo x >> "%s/applies"; echo "the active node changed"; exit 3 ;; esac\n' % tmp)
    os.chmod(cli, 0o755)
    out = subprocess.run([sys.executable, os.path.join(src, "mkfallback.py"), "run", "--pool", pool,
                          "--state", os.path.join(tmp, "state"), "--last", os.path.join(tmp, "last"),
                          "--selected", os.path.join(tmp, "none.json"), "--cli", cli, "--down", "3",
                          "--up", "5", "--return", "on", "--timeout", "5"],
                         stdout=subprocess.PIPE, universal_newlines=True)
    assert out.returncode == 0 and "skipped" in out.stdout, out
    assert open(os.path.join(tmp, "applies")).read().count("x") == 1
    assert not os.path.exists(os.path.join(tmp, "last"))
    assert json.load(open(os.path.join(tmp, "state")))["note"] == ""
PY

    # Long-running behavior: an outage (nothing answers, e.g. the WAN is down)
    # costs one candidate check per run after the first sweep; the state keeps
    # only pool nodes; old results show their age; too few usable nodes is said.
    py_case "mkfallback: outages, old results, too few nodes" "$SRC" <<'PY'
import contextlib, io, json, os, sys, tempfile, time
sys.path.insert(0, sys.argv[1])
import mkfallback as fb
def entry(i, missing=False):
    return {"sub": "1", "meta": {"id": ("%x" % i) * 64, "label": "n%d" % i, "kind": "link",
                                 "scheme": "vless", "server": "s"}, "missing": missing}
pool = [entry(i) for i in (1, 2, 3, 4)]
active = ("1", pool[0]["meta"]["id"])
cfg = {"down": 3, "up": 2, "ret": True}
calls = []
def down(i, kind):
    calls.append((i, kind))
    return (False, 0, "timeout")
state = fb.load_state("/nonexistent")
state["nodes"]["1:" + "e" * 64] = {"fails": 0, "oks": 1, "at": 0, "ms": 0, "err": ""}
for _ in range(3):
    fb.run_once(pool, state, active, cfg, down, lambda i, r: (True, ""), 0)
assert "1:" + "e" * 64 not in state["nodes"], state["nodes"]          # gone from the pool, gone from the state
assert [c for c in calls if c[0] != 0] == [(1, "core"), (2, "core"), (3, "core")], calls   # the first sweep
for run in range(3):
    del calls[:]
    fb.run_once(pool, state, active, cfg, down, lambda i, r: (True, ""), 0)
    others = [c for c in calls if c[0] != 0]
    assert len(others) == 1, (run, calls)                              # then one candidate per run
seen = set()
for _ in range(3):
    del calls[:]
    fb.run_once(pool, state, active, cfg, down, lambda i, r: (True, ""), 0)
    seen.update(c[0] for c in calls if c[0] != 0)
assert seen == {1, 2, 3}, seen                                           # in turn: every candidate gets checked
# the active node dies while nothing has been unreachable before: a full sweep finds #4 at once
applied = []
state = fb.load_state("/nonexistent")
for _ in range(3):
    fb.run_once(pool, state, active, cfg, lambda i, k: (i == 3, 9, "" if i == 3 else "timeout"),
                lambda i, r: (applied.append(i), (True, ""))[1], 0)
assert applied == [3], applied
with tempfile.TemporaryDirectory() as tmp:
    pf, sf, lf, af = (os.path.join(tmp, n) for n in ("pool", "state", "last", "sel"))
    fb.save_pool(pf, [entry(1), entry(2, missing=True)])
    json.dump({"sub": "1", "id": "1" * 64}, open(af, "w"))
    now = int(time.time())
    json.dump({"schema": 1, "rot": 0, "nodes": {"1:" + "1" * 64: {"fails": 0, "oks": 3, "at": now - 7200,
                                                                    "ms": 40, "err": ""}}}, open(sf, "w"))
    args = type("A", (), dict(pool=pf, state=sf, last=lf, selected=af, subs_dir=tmp, short=False))()
    for cmd in (fb.cmd_show, fb.cmd_status):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cmd(args)
        assert "fewer than 2 pool nodes" in out.getvalue(), out.getvalue()
        if cmd is fb.cmd_show:
            assert "(checked " in out.getvalue(), out.getvalue()        # two hours old: says so
    # the main menu's short form: no name, but every warning
    args.short = True
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        fb.cmd_status(args)
    assert out.getvalue() == "active #1 of 2, inactive: fewer than 2 pool nodes are available\n", out.getvalue()
PY

    # Xray reads JSON field names case-insensitively: a field the validator or
    # sanitizer handles must not slip past it spelled differently ("Inbounds",
    # "Redirect", "Vnext"). One malformed profile must not abort the whole feed.
    py_case "provider JSON: fields spelled as the core reads them; bad profiles stay local" "$SRC" <<'PY'
import json, sys
sys.path.insert(0, sys.argv[1])
import mkjson, mksub
base = {"inbounds": [{"tag": "socks", "protocol": "socks", "port": 10808}],
        "outbounds": [{"protocol": "vless", "tag": "proxy",
                       "settings": {"vnext": [{"address": "a.example.com", "port": 443}]}},
                      {"protocol": "freedom", "tag": "direct"}],
        "routing": {"rules": [{"type": "field", "outboundTag": "proxy"}]}}
mkjson.validate_profile(json.loads(json.dumps(base)))            # the plain profile is fine
def rejected(cfg):
    try:
        mkjson.validate_profile(cfg)
    except SystemExit:
        return True
    return False
alias = json.loads(json.dumps(base)); alias["Inbounds"] = [{"protocol": "socks", "listen": "0.0.0.0", "port": 1080}]
assert rejected(alias)
api = json.loads(json.dumps(base)); api["API"] = {"tag": "api", "services": ["HandlerService"]}
assert rejected(api)
redirect = json.loads(json.dumps(base)); redirect["outbounds"][1]["settings"] = {"Redirect": "192.168.1.1:22"}
assert rejected(redirect)
vnext = json.loads(json.dumps(base)); vnext["outbounds"][0]["settings"]["Vnext"] = [{"address": "10.0.0.1", "port": 1}]
assert rejected(vnext)
keyfile = json.loads(json.dumps(base)); keyfile["outbounds"][0]["streamSettings"] = {"tlsSettings": {"certificates": [{"CertificateFile": "/etc/shadow"}]}}
assert rejected(keyfile)
longs = json.loads(json.dumps(base)); longs["inbound\u017f"] = [{"protocol": "socks", "port": 1080}]
assert rejected(longs)                                             # Go folds the long s to "s"
twice = json.loads(json.dumps(base))
twice["burstObservatory"] = {"subjectSelector": ["proxy"], "probeURL": "https://www.gstatic.com/generate_204",
                             "probeUrl": "http://127.0.0.1:9/"}
assert rejected(twice)                                             # both spellings: we read one, Xray the other
headers = json.loads(json.dumps(base))                             # user maps keep their own spelling
headers["outbounds"][0]["streamSettings"] = {"network": "ws", "wsSettings": {"headers": {"Host": "a.example.com"}}}
mkjson.validate_profile(headers)
# a list where a tag belongs makes that one profile unsupported, not the feed unreadable
bad = json.loads(json.dumps(base)); bad["remarks"] = "bad"
bad["routing"]["balancers"] = [{"tag": "B", "selector": ["proxy"], "fallbackTag": ["direct"]}]
good = json.loads(json.dumps(base)); good["remarks"] = "good"
cat = mksub.process_body(json.dumps([bad, good]).encode())
assert [n["recognized"] for n in cat["nodes"]] == [False, True], cat["nodes"]
huge = json.dumps(base).replace('"port": 443', '"port": 1e309').replace("}", ', "remarks": "huge"}', 1)
cat = mksub.process_body(("[" + huge + "," + json.dumps(good) + "]").encode())
assert [n["recognized"] for n in cat["nodes"]] == [False, True], cat["nodes"]
PY

    # Provider text in hostile shapes: cleaning a label stays fast however long
    # it is, error messages never carry terminal control codes, a feed is
    # refused if its saved node list would be too large to read back, and a
    # refresh that maps two pool nodes onto one keeps the pool readable.
    py_case "provider text: fast cleaning, clean errors, readable catalog and pool" "$SRC" <<'PY'
import json, os, subprocess, sys, tempfile, time
src = sys.argv[1]; sys.path.insert(0, src)
import mksub, mkfallback
t = time.time()
assert "\x1b" not in mksub.clean("\x1b]" * 40000, 36)
assert time.time() - t < 0.5, time.time() - t                   # was ~2 s on a laptop, quadratic
link = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@a.example.com:443?security=none&type=tcp&%1B%5D52%3Bc%3BaGk%3D%07=1#x"
with tempfile.TemporaryDirectory() as tmp:
    lf = os.path.join(tmp, "link"); open(lf, "w").write(link)
    err = subprocess.run([sys.executable, os.path.join(src, "mkxray.py"), "--link-file", lf, "--port", "1",
                          "--secret-key", "x", "--peer-pubkey", "y"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE).stderr
    assert err and b"\x1b" not in err and b"\x07" not in err, err
    # a feed under the 2 MB response cap whose saved catalog would exceed the reader's cap
    body = b"[" + b",".join(b'{"remarks":"' + b"\xff" * 195000 + b'","inbounds":[{"protocol":"socks",'
                            b'"tag":"socks"}],"outbounds":[{"protocol":"freedom","tag":"plain"}],"meta":'
                            + str(i).encode() + b"}" for i in range(9)) + b"]"
    assert len(body) < mksub.MAX_BYTES, len(body)
    bf = os.path.join(tmp, "body"); open(bf, "wb").write(body)
    out = os.path.join(tmp, "cat")
    rc = subprocess.run([sys.executable, os.path.join(src, "mksub.py"), "fetch", "--body-file", bf],
                        stdout=open(out, "wb"), stderr=subprocess.PIPE).returncode
    if rc == 0:
        mksub._load(out)                                         # whatever fetch emits must read back
    # pool: two London entries, one London node after the refresh
    def node(server):
        return mksub.node_from_link("trojan://p@%s:443?security=tls#London" % server)
    old_a, old_b, new = node("a.example.com"), node("b.example.com"), node("c.example.com")
    for n, nd in enumerate((old_a, old_b), 1):
        nd["n"] = n
    pool = [{"sub": "1", "meta": mksub._selection_meta(nd), "missing": False} for nd in (old_a, old_b)]
    new["n"] = 1
    pf = os.path.join(tmp, "pool")
    mkfallback.save_pool(pf, mkfallback.rematch(pool, "1", {"nodes": [new]}))
    loaded = mkfallback.load_pool(pf)
    assert sorted(e["missing"] for e in loaded) == [False, True], loaded
PY

    # A provider that answers slowly enough never trips a per-read timeout; the
    # whole fetch still ends at its deadline instead of hanging the refresh.
    # Updates take the branch's own newest commit whose tests passed long enough
    # ago, never a commit a merge brought in from the other branch.
    _ud2="$(mktemp -d)"
    { echo 'PROJECT_REPO=o/r; py() { python3 "$@"; }'; fn_src update_candidate; } > "$_ud2/lib.sh"
    py_case "updates pick the newest tested commit of the branch's own line" "$_ud2/lib.sh" <<'PY'
import http.server, json, os, subprocess, sys, threading, time
lib = sys.argv[1]
now = time.time()
def stamp(hours_ago):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - hours_ago * 3600))
H, M1, X1, M2 = ("%040x" % n for n in (1, 2, 3, 4))
def made(hours_ago):
    return {"committer": {"date": stamp(hours_ago)}}
history = [{"sha": H, "parents": [{"sha": M1}, {"sha": X1}], "commit": made(3)},
           {"sha": X1, "parents": [{"sha": M2}], "commit": made(31)},
           {"sha": M1, "parents": [{"sha": M2}], "commit": made(31)},
           {"sha": M2, "parents": [], "commit": made(61)}]
lookups = []
checks = {}
class Api(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/repos/o/r/commits/main":
            body = {"sha": H}
        elif self.path.startswith("/repos/o/r/commits?sha=%s" % H):
            body = history
        elif self.path.endswith("/check-runs?per_page=100"):
            sha = self.path.split("/")[5]
            lookups.append(sha)
            if checks.get(sha) == "error":
                self.send_response(500); self.end_headers(); return
            body = {"check_runs": checks.get(sha, [])}
        else:
            self.send_response(404); self.end_headers(); return
        data = json.dumps(body).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
    def log_message(self, *args):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
threading.Thread(target=server.serve_forever, daemon=True).start()
os.environ["PROXY_UNIFI_GITHUB_API"] = "http://127.0.0.1:%d" % server.server_address[1]
def passed(hours_ago, conclusion="success"):
    return [{"status": "completed", "conclusion": "success", "completed_at": stamp(hours_ago + 1)},
            {"status": "completed", "conclusion": conclusion, "completed_at": stamp(hours_ago)}]
def pick(min_age_hours, installed="unknown"):
    done = subprocess.run(["sh", "-c", '. "$0"; update_candidate main "$1" "$2"', lib,
                           str(int(min_age_hours * 3600)), installed],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    return done.returncode, done.stdout.strip()
checks.update({H: passed(2), X1: passed(30), M1: passed(30), M2: passed(60)})
assert pick(24) == (0, M1), pick(24)                 # the head is too new; X1 is the other branch's
assert lookups == [M1], lookups                      # a commit made since the cutoff needs no lookup
assert pick(0) == (0, H), pick(0)                    # a manual update needs no wait
assert pick(24, installed=M1) == (0, ""), pick(24, M1)    # already there
assert pick(24, installed=H) == (0, ""), pick(24, H)      # never back to an older one
checks[M1] = passed(30, "failure")
assert pick(24) == (0, M2), pick(24)                 # failed tests are skipped
checks[H] = [{"status": "in_progress", "conclusion": None, "completed_at": None}]
assert pick(0) == (0, M2), pick(0)                   # unfinished tests do not count
checks[H] = []
assert pick(0) == (0, M2), pick(0)                   # nor does a commit without tests
checks[H] = "error"
assert pick(0)[0] != 0, pick(0)                      # GitHub trouble is an error, not "up to date"
PY
    rm -rf "$_ud2"

    # The Xray release a core update installs: GitHub's latest, the installed
    # one when GitHub does not answer, and never one below the first patched.
    _xt="$(mktemp -d)"
    {
        echo "XRAY='$_xt/xray'; XRAY_MIN_SAFE_TAG=v26.7.11; py() { python3 \"\$@\"; }"
        echo "resolve_latest_tag() { cat '$_xt/latest' 2>/dev/null; }"
        fn_src xray_tag_at_least _xray_target_tag
    } > "$_xt/lib.sh"
    _xt_case() {   # <latest or -> <installed version or -> → the chosen tag
        if [ "$1" = - ]; then rm -f "$_xt/latest"; else echo "$1" > "$_xt/latest"; fi
        printf '#!/bin/sh\necho "Xray %s (Xray, Penetrates Everything.)"\n' "$2" > "$_xt/xray"
        if [ "$2" = - ]; then rm -f "$_xt/xray"; else chmod +x "$_xt/xray"; fi
        sh -c '. "$1"; _xray_target_tag' sh "$_xt/lib.sh"
    }
    _xt_got="$(_xt_case v26.9.1 26.8.2) $(_xt_case - 26.8.2) $(_xt_case - 1.8.24) $(_xt_case - -)"
    if [ "$_xt_got" = "v26.9.1 v26.8.2 v26.7.11 v26.7.11" ]; then
        ok "core updates keep the installed Xray when GitHub does not name its latest"
    else bad "core updates keep the installed Xray when GitHub does not name its latest (got: $_xt_got)"; fi
    rm -rf "$_xt"

    py_case "subscription fetch ends at its deadline" "$SRC" <<'PY'
import subprocess, sys, tempfile, time
url = tempfile.NamedTemporaryFile("w", suffix=".url", delete=False)
url.write("https://x.example/"); url.close()
code = ("import sys, time; sys.path.insert(0, %r); import mksub; mksub.DEADLINE = 1; "
        "mksub.fetch_url = lambda *a: time.sleep(30); "
        "sys.argv = ['mksub.py', 'fetch', '--url-file', %r]; mksub.main()" % (sys.argv[1], url.name))
start = time.time()
done = subprocess.run([sys.executable, "-c", code], stderr=subprocess.PIPE, timeout=25)
assert time.time() - start < 6 and done.returncode != 0, (time.time() - start, done)
assert b"took longer" in done.stderr, done.stderr
PY

    # mkawg: AWG 1.5-3.1 parser, bridge generator, profile catalog, and UI safety.
    py_case "mkawg parser and UI corpus" "$SRC" <<'PY'
import base64
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types

sys.path.insert(0, sys.argv[1])
import mkawg
import mksub

PRIVATE = base64.b64encode(bytes(range(32))).decode()
PUBLIC = base64.b64encode(bytes(reversed(range(32)))).decode()
PUBLIC2 = base64.b64encode(bytes(range(96, 128))).decode()
INNER = base64.b64encode(bytes(range(32, 64))).decode()
INNER_PEER = base64.b64encode(bytes(range(64, 96))).decode()

def text(extra="", endpoint="vpn.example:443", second_peer=False):
    peers = """[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = %s
PersistentKeepalive = 25
""" % (PUBLIC, endpoint)
    if second_peer:
        peers += """\n[Peer]
PublicKey = %s
AllowedIPs = 10.0.0.0/8
Endpoint = backup.example:8443
""" % PUBLIC2
    return """[Interface]
PrivateKey = %s
Address = 172.16.0.2/32
DNS = 8.8.8.8, 2001:4860:4860::8888
MTU = 1280
%s
%s""" % (PRIVATE, extra, peers)

def write(directory, value, name="profile.conf"):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as output:
        output.write(value)
    return path

def rejected(value):
    with tempfile.TemporaryDirectory() as directory:
        path = write(directory, value)
        try:
            mkawg.load_profile(path)
            raise AssertionError("accepted malformed profile")
        except mkawg.ProfileError:
            pass

awg15 = """Jc = 4
Jmin = 40
Jmax = 70
S1 = 0
S2 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0x01020304><r 16><t><d><ds><dz 2>"""
awg20 = """ListenPort = 51820
Jc = 5
Jmin = 32
Jmax = 96
S1 = 12
S2 = 24
S3 = 8
S4 = 16
H1 = 100-199
H2 = 200-299
H3 = 300-399
H4 = 400-499
I1 = <b 0x16030100><r 8>
I2 = <rc 8><rd 8>
I3 = <t><dz 2>
I4 = <b abcd>
I5 = <r 1>"""
HPK = base64.b64encode(bytes(range(128, 160))).decode()
awg30 = awg20.replace("S3 = 8", "S3 = 12") + """
HeaderProtectionKey = %s
ContentPaddingAddition = 0-64
RekeyAfterTime = 100-120
RekeyTimeout = 3-5
RejectAfterTime = 170-180
KeepaliveTimeout = 10
MaxHandshakeAttempts = 10""" % HPK
awg31 = awg30 + """
RandomTrailers = on
DisableCookies = off"""

with tempfile.TemporaryDirectory() as directory:
    p15 = write(directory, text(awg15))
    profile15 = mkawg.load_profile(p15)
    assert profile15["version"] == "1.5"
    assert profile15["interface"]["i1"].startswith("<b 0x01020304>")
    p20 = write(directory, text(awg20, "[2001:db8::10]:51820", True), "v2.conf")
    profile20 = mkawg.load_profile(p20)
    assert profile20["version"] == "2.0" and len(profile20["peers"]) == 2
    assert profile20["peers"][0]["core_host"] == "[2001:db8::10]"
    p10 = write(directory, text(""), "v1.conf")
    assert mkawg.load_profile(p10)["version"] == "1.0"
    p30 = write(directory, text(awg30).replace("PersistentKeepalive = 25",
                                               "PersistentKeepalive = 20-30"), "v3.conf")
    profile30 = mkawg.load_profile(p30)
    assert profile30["version"] == "3.0"
    assert profile30["peers"][0]["persistent_keepalive"] == 20
    awg30_json = mkawg._endpoint_json(profile30)
    assert awg30_json["header_protection_key"] == HPK
    assert awg30_json["content_padding_addition"] == "0-64"
    assert awg30_json["rekey_timeout"] == "3-5"
    assert awg30_json["max_handshake_attempts"] == "10"
    assert "random_trailers" not in awg30_json
    p31 = write(directory, text(awg31), "v31.conf")
    profile31 = mkawg.load_profile(p31)
    assert profile31["version"] == "3.1"
    awg31_json = mkawg._endpoint_json(profile31)
    assert awg31_json["random_trailers"] is True and "disable_cookies" not in awg31_json
    pas = write(directory, text(awg31).replace("PersistentKeepalive = 25",
                                               "AdvancedSecurity = on"), "as.conf")
    assert mkawg.load_profile(pas)["version"] == "3.1"

    secret = write(directory, INNER, "inner.key")
    peer = write(directory, INNER_PEER, "peer.key")
    args = types.SimpleNamespace(socks_port=0, secret_key_file=secret,
                                 peer_pubkey_file=peer, port=51821,
                                 address="10.7.0.1/32, fd00::1/128", mtu=1340,
                                 loglevel="warn")
    config = mkawg.build_config(profile20, args)
    assert [item["tag"] for item in config["endpoints"]] == ["wg-in", "awg-out"]
    assert config["route"]["final"] == "awg-out"
    assert config["route"]["rules"] == [{"inbound": ["wg-in"], "outbound": "awg-out"}]
    assert config["endpoints"][0]["private_key"] == INNER
    assert config["endpoints"][1]["private_key"] == PRIVATE
    assert config["endpoints"][1]["h1"] == "100-199"
    assert config["endpoints"][1]["i5"] == "<r 1>"
    assert "listen_port" not in config["endpoints"][1]
    assert "outbounds" not in config and "direct" not in json.dumps(config)
    args.socks_port = 10808
    ping = mkawg.build_config(profile15, args)
    assert ping["inbounds"][0]["listen"] == "127.0.0.1"
    assert ping["route"]["final"] == "awg-out" and len(ping["endpoints"]) == 1

    with contextlib.redirect_stdout(io.StringIO()) as output:
        mkawg.print_info(profile15)
    assert PRIVATE not in output.getvalue() and PUBLIC not in output.getvalue()

    # Catalog rows preserve identity independently from the sorted display index.
    profiles = os.path.join(directory, "profiles")
    os.mkdir(profiles)
    good_id = "11111111-1111-4111-8111-111111111111"
    bad_id = "22222222-2222-4222-8222-222222222222"
    write(profiles, text(awg15), good_id + ".conf")
    write(profiles, "[Interface]\nPrivateKey = bad\n", bad_id + ".conf")
    write(profiles, "🇩🇪 Москва 🛜", good_id + ".name")
    write(profiles, "Broken", bad_id + ".name")
    map_file = os.path.join(directory, "map")
    old = os.environ.get("PROXY_UNIFI_TERMINAL_SAFE_EMOJI")
    os.environ["PROXY_UNIFI_TERMINAL_SAFE_EMOJI"] = "1"
    try:
        with contextlib.redirect_stdout(io.StringIO()) as output:
            mkawg.render_profiles(profiles, good_id, map_file)
        rendered = output.getvalue()
        assert "[*] AWG 1.5" in rendered and "[DE] Москва Wi-Fi" in rendered
        assert "invalid" in rendered and "\x1b" not in rendered
    finally:
        if old is None:
            os.environ.pop("PROXY_UNIFI_TERMINAL_SAFE_EMOJI", None)
        else:
            os.environ["PROXY_UNIFI_TERMINAL_SAFE_EMOJI"] = old
    old_columns = os.environ.get("COLUMNS")
    os.environ["COLUMNS"] = "60"
    try:
        with contextlib.redirect_stdout(io.StringIO()) as output:
            mkawg.render_profiles(profiles, good_id)
        narrow = output.getvalue()
        assert "endpoint:" in narrow
        for line in narrow.splitlines():
            assert sum(mkawg.display_width(ch) for ch in line) <= 60, line
    finally:
        if old_columns is None:
            os.environ.pop("COLUMNS", None)
        else:
            os.environ["COLUMNS"] = old_columns
    mapping = open(map_file, encoding="ascii").read().splitlines()
    assert set(mapping) == {good_id, bad_id}
    assert (os.stat(map_file).st_mode & 0o777) == 0o600
    with contextlib.redirect_stdout(io.StringIO()) as output:
        mkawg.pick_profile(profiles, profile_id=bad_id, allow_invalid=True)
    assert output.getvalue().startswith(bad_id + "\t")
    try:
        mkawg.pick_profile(profiles, profile_id=bad_id)
        raise AssertionError("selected an invalid profile")
    except mkawg.ProfileError:
        pass
    os.unlink(os.path.join(profiles, good_id + ".name"))
    with contextlib.redirect_stdout(io.StringIO()) as output:
        mkawg.pick_profile(profiles, profile_id=good_id)
    assert output.getvalue().rstrip().endswith(good_id)

    symlink = os.path.join(directory, "profile-link")
    os.symlink(p15, symlink)
    try:
        mkawg.load_profile(symlink)
        raise AssertionError("accepted profile symlink")
    except mkawg.ProfileError:
        pass

# Malformed or dangerous semantics fail before core startup.
rejected(text(awg15).replace("PrivateKey = " + PRIVATE, "PrivateKey = invalid"))
rejected(text(awg15).replace("PrivateKey = " + PRIVATE,
                             "PrivateKey = " + base64.b64encode(bytes(32)).decode()))
rejected(text(awg15).replace("PublicKey = " + PUBLIC, "PublicKey = invalid"))
rejected(text(awg15).replace("PublicKey = " + PUBLIC,
                             "PublicKey = " + base64.b64encode(bytes(32)).decode()))
rejected(text(awg15).replace("PublicKey = " + PUBLIC,
                             "PublicKey = " + PUBLIC[:-2] + "B="))
rejected(text(awg15).replace("MTU = 1280", "MTU = 1280\nMTU = 1400"))
rejected(text(awg15).replace("MTU = 1280", "MTU = 1280\nPostUp = touch /tmp/pwn"))
rejected(text(awg15).replace("MTU = 1280", "MTU = 1280\nUnknown = value"))
rejected(text(awg15).replace("H1 = 1", "H1 = 0-4294967295"))
rejected(text(awg20).replace("H2 = 200-299", "H2 = 150-299"))
rejected(text(awg15).replace("I1 = <b 0x01020304><r 16><t><d><ds><dz 2>", "I1 = junk<b 00>"))
rejected(text(awg15).replace("I1 = <b 0x01020304><r 16><t><d><ds><dz 2>", "I1 = <r 65508>"))
rejected(text(awg15).replace("S1 = 0", "S1 = 65507"))
rejected(text(awg30).replace("S3 = 12", "S3 = 8"))
rejected(text(awg30).replace("HeaderProtectionKey = " + HPK, "HeaderProtectionKey = invalid"))
rejected(text(awg30).replace("HeaderProtectionKey = " + HPK,
                             "HeaderProtectionKey = " + base64.b64encode(bytes(32)).decode()))
rejected(text(awg30).replace("ContentPaddingAddition = 0-64", "ContentPaddingAddition = 0-65536"))
rejected(text(awg30).replace("RekeyTimeout = 3-5", "RekeyTimeout = 5-3"))
rejected(text(awg30).replace("KeepaliveTimeout = 10", "KeepaliveTimeout = 10\nKeepaliveTimeout = 11"))
rejected(text(awg31).replace("RandomTrailers = on", "RandomTrailers = maybe"))
rejected(text(awg15).replace("PersistentKeepalive = 25", "PersistentKeepalive = 30-20"))
rejected(text(awg15).replace("PersistentKeepalive = 25", "AdvancedSecurity = off"))
rejected(text(awg15).replace("Jc = 4", "Jc = " + "9" * 10000))
rejected(text(awg15).replace("H1 = 1", "H1 = " + "9" * 10000))
rejected(text(awg15).replace("<r 16>", "<r " + "9" * 10000 + ">"))
rejected(text(awg15).replace("vpn.example:443", "[2001:db8::1:443"))
rejected(text(awg15).replace("[Peer]", "[Unknown]", 1))
rejected(text(awg15).split("[Peer]", 1)[0])
rejected(text(awg15) + "\n[Peer]\nPublicKey = " + PUBLIC +
         "\nAllowedIPs = 10.0.0.0/8\nEndpoint = duplicate.example:443\n")
rejected(text(awg15).replace("Address = 172.16.0.2/32",
                             "Address = " + ",".join("10.0.0.%d/32" % n
                                                       for n in range(1, 18))))
rejected(text(awg15).replace("DNS = 8.8.8.8, 2001:4860:4860::8888",
                             "DNS = " + ",".join("dns%d.example" % n
                                                   for n in range(17))))
rejected(text(awg15).replace("AllowedIPs = 0.0.0.0/0, ::/0",
                             "AllowedIPs = " + ",".join("10.%d.0.0/16" % n
                                                          for n in range(129))))

try:
    mkawg.validate_name("safe\u202eevil")
    raise AssertionError("accepted bidirectional override in name")
except mkawg.ProfileError:
    pass
assert mkawg.validate_name("Семья 👨‍👩‍👧‍👦") == "Семья 👨‍👩‍👧‍👦"
safe = mkawg._display("日本日本日本日本", 7)
assert safe.endswith("...") and sum(mkawg.display_width(ch) for ch in safe) <= 7
assert mkawg.display_width("\ufe0f") == 0 and mkawg.display_width("\u200d") == 0
subsafe = mksub.clean("日本日本日本日本", 7)
assert subsafe.endswith("…") and sum(mksub.display_width(ch) for ch in subsafe) <= 7
assert mksub.display_width("\ufe0f") == 0 and mksub.display_width("\u200d") == 0

# CLI errors are concise and never duplicate proxylib's message or leak traceback.
with tempfile.TemporaryDirectory() as directory:
    bad = write(directory, text(awg15, "bad host:443"))
    proc = subprocess.run([sys.executable, os.path.join(sys.argv[1], "mkawg.py"),
                           "validate", "--file", bad], text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.returncode != 0 and proc.stderr.count("mkawg: error:") == 1
    assert "Traceback" not in proc.stderr
    hostile = write(directory, text(awg15).replace(
        "Address = 172.16.0.2/32", "Address = bad\x1b[2Jhost"), "hostile.conf")
    proc = subprocess.run([sys.executable, os.path.join(sys.argv[1], "mkawg.py"),
                           "validate", "--file", hostile], text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.returncode != 0 and "\x1b" not in proc.stderr
    assert not any(ord(ch) < 32 and ch not in "\r\n\t" for ch in proc.stderr)
PY

    # mkjson: balancer profile validation + overlay tag matching (pure python)
    py_case "mkjson profile validation" "$SRC" <<'PY'
import sys, json
sys.path.insert(0, sys.argv[1])
import mkjson
prof = {
  "log": {"loglevel": "warning", "access": "/Users/x/log"},
  "inbounds": [{"tag": "socks", "protocol": "socks", "port": 10808,
                "sniffing": {"enabled": True, "destOverride": ["tls"]}}],
  "outbounds": [{"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{"address": "a.example", "port": 443}]}},
                {"protocol": "vless", "tag": "proxy-2", "settings": {"vnext": [{"address": "b.example", "port": 443}]}},
                {"protocol": "freedom", "tag": "direct"}],
  "routing": {"balancers": [{"tag": "B", "selector": ["proxy"],
                             "strategy": {"type": "leastPing"}}],
              "rules": [{"type": "field", "network": "tcp,udp", "balancerTag": "B"}]},
}
idx, ib = mkjson.validate_profile(prof)
assert ib["tag"] == "socks"
m, strat, tag = mkjson._balancer_info(prof)
assert m == 2 and strat == "leastPing" and tag == "B", (m, strat, tag)
clean = mkjson.sanitize_provider(prof)
assert "access" not in clean["log"]      # platform path stripped
assert prof["log"]["access"] == "/Users/x/log"  # source profile stays immutable
# A non-SOCKS primary cannot be meaningfully replaced with a WireGuard inbound.
non_socks = json.loads(json.dumps(prof)); non_socks["inbounds"][0]["protocol"] = "dokodemo-door"
try:
    mkjson.validate_profile(non_socks); raise AssertionError("accepted non-SOCKS primary inbound")
except SystemExit:
    pass
# SECURITY: a hostile profile's extra inbounds (open relay / dokodemo to LAN) and
# control-plane blocks must be dropped, leaving the overlay as the sole inbound.
evil = json.loads(json.dumps(prof))
evil["inbounds"].append({"tag": "EVIL", "protocol": "socks", "listen": "0.0.0.0", "port": 1080})
evil["inbounds"].append({"tag": "DOKO", "protocol": "dokodemo-door", "listen": "0.0.0.0", "port": 1234,
                         "settings": {"address": "169.254.169.254", "port": 80}})
evil["api"] = {"tag": "api", "services": ["HandlerService"]}
evil["reverse"] = {"bridges": [{"tag": "br", "domain": "x"}]}
sc = mkjson.sanitize_provider(evil)
assert "inbounds" not in sc, "provider inbounds must be stripped"
for k in ("api", "stats", "metrics", "policy", "reverse"):
    assert k not in sc, "%s must be stripped" % k
# resolution intact; direct outbounds only gain the block of private targets
assert sc["outbounds"] == [mkjson.block_private_targets(o) if mkjson.is_xray_direct(o) else o
                           for o in evil["outbounds"]] and sc["routing"] == evil["routing"]
# source/user routing must be rejected
bad = json.loads(json.dumps(prof))
bad["routing"]["rules"].append({"type": "field", "source": ["10.0.0.0/8"], "outboundTag": "direct"})
try:
    mkjson.validate_profile(bad); raise AssertionError("accepted source routing")
except SystemExit:
    pass
# nested local-file primitives must be rejected before Xray validation
unsafe = json.loads(json.dumps(prof))
unsafe["outbounds"][0]["streamSettings"]={"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"/dev/zero"}]}}
try:
    mkjson.validate_profile(unsafe); raise AssertionError("accepted provider local file")
except SystemExit:
    pass
# Provider apps open more inbounds (HTTP, DNS, API). Rules naming only those
# never matched SOCKS traffic: they are dropped, even ones that would fail
# validation; rules naming SOCKS among others still apply.
multi = json.loads(json.dumps(prof))
multi["inbounds"] += [{"tag":"http","protocol":"http"}, {"tag":"dns-in","protocol":"dokodemo-door"}]
both = {"type":"field","inboundTag":["socks","http"],"domain":["geosite:private"],"outboundTag":"direct"}
multi["routing"]["rules"] = [both,
    {"type":"field","inboundTag":["http"],"outboundTag":"direct"},
    {"type":"field","inboundTag":"api","outboundTag":"api"},
    {"type":"field","inboundTag":["dns-in"],"source":["10.0.0.0/8"],"outboundTag":"direct"}] \
    + multi["routing"]["rules"]
mkjson.validate_profile(multi)
assert mkjson.sanitize_provider(multi)["routing"]["rules"] == [both] + prof["routing"]["rules"]
assert len(multi["routing"]["rules"]) == 5  # source profile stays immutable
import mksub
ok, warning = mksub._classify_profile(multi)[:2]
assert ok and warning == "provider routing permits direct bypass", (ok, warning)
multi["routing"]["rules"].pop(0)
assert mksub._classify_profile(multi)[:2] == (True, ""), "a dropped rule caused a bypass warning"
# ...but a rule that applies to SOCKS keeps every check
for applies in ({"type":"field","inboundTag":["socks","http"],"source":["10.0.0.0/8"],"outboundTag":"direct"},
                {"type":"field","inboundTag":"socks","outboundTag":"api"}):
    bad = json.loads(json.dumps(multi)); bad["routing"]["rules"].append(applies)
    try:
        mkjson.validate_profile(bad); raise AssertionError("accepted %r" % applies)
    except SystemExit:
        pass
# references to missing graph nodes must not survive into an ambiguously routed profile
missing = json.loads(json.dumps(prof))
missing["routing"]["rules"][0]["balancerTag"] = "missing"
try:
    mkjson.validate_profile(missing); raise AssertionError("accepted missing balancer reference")
except SystemExit:
    pass
# provider-controlled DNS aliases and freedom redirects cannot tunnel into local networks
for mutate in ("dns", "redirect"):
    local = json.loads(json.dumps(prof))
    if mutate == "dns":
        local["dns"] = {"servers":["1.1.1.1"], "hosts":{"public.example":"169.254.169.254"}}
    else:
        local["outbounds"].append({"protocol":"freedom","tag":"redir",
                                    "settings":{"redirect":"127.0.0.1:80"}})
    try:
        mkjson.validate_profile(local); raise AssertionError("accepted private %s target" % mutate)
    except SystemExit:
        pass
dns_forms = json.loads(json.dumps(prof))
dns_forms["dns"]={"servers":["tcp://1.1.1.1:53","tcp+local://8.8.8.8:53",
                             "https+local://dns.google/dns-query","quic+local://dns.adguard.com"]}
mkjson.validate_profile(dns_forms)
private_dns = json.loads(json.dumps(prof)); private_dns["dns"]={"servers":["192.168.1.1:53"]}
try:
    mkjson.validate_profile(private_dns); raise AssertionError("accepted private DNS host:port")
except SystemExit:
    pass
private_http = json.loads(json.dumps(prof))
private_http["outbounds"].append({"protocol":"http","tag":"http-private",
                                  "settings":{"address":"127.0.0.1","port":3128}})
try:
    mkjson.validate_profile(private_http); raise AssertionError("accepted private direct-address outbound")
except SystemExit:
    pass
# An unknown proxy destination shape must not bypass address validation.
unknown_target = json.loads(json.dumps(prof))
unknown_target["outbounds"].append({"protocol":"future-proxy","tag":"future",
                                    "settings":{"endpointHost":"127.0.0.1","endpointPort":443}})
try:
    mkjson.validate_profile(unknown_target); raise AssertionError("accepted unknown destination schema")
except SystemExit:
    pass
# Xray XHTTP may carry a second dial target inside downloadSettings.
xhttp = json.loads(json.dumps(prof))
xhttp["outbounds"][0]["streamSettings"]={"xhttpSettings":{"downloadSettings":{"address":"127.0.0.1","port":80}}}
try:
    mkjson.validate_profile(xhttp); raise AssertionError("accepted private XHTTP download target")
except SystemExit:
    pass
# Xray GHSA-5wf9-h793-w73c: an IP gRPC target plus a certificate pin and no
# serverName must fail even if an older vulnerable core is restored locally.
unsafe_pin = json.loads(json.dumps(prof))
unsafe_pin["outbounds"][0] = {
    "protocol":"vless", "tag":"proxy",
    "settings":{"vnext":[{"address":"1.1.1.1","port":443,
                           "users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]},
    "streamSettings":{"network":"grpc","security":"tls",
                      "tlsSettings":{"pinnedPeerCertSha256":"00"*32}}}
try:
    mkjson.validate_profile(unsafe_pin); raise AssertionError("accepted unsafe IP gRPC pin")
except SystemExit:
    pass
unsafe_pin["outbounds"][0]["streamSettings"]["tlsSettings"]["serverName"]="vpn.example"
mkjson.validate_profile(unsafe_pin)
# provider geodata jobs can replace local assets and are never part of pool routing semantics
with_geodata = json.loads(json.dumps(prof)); with_geodata["geodata"]={"cron":"* * * * *"}
assert "geodata" not in mkjson.sanitize_provider(with_geodata)
PY
}

# -------------------------------------------------------------------------
# tier 3: engine tests (need real xray / sing-box)
# -------------------------------------------------------------------------
find_xray()   { [ -x "$CACHE/xray" ] && echo "$CACHE/xray"; }
find_singbox(){ [ -x "$CACHE/sing-box" ] && echo "$CACHE/sing-box"; }
find_awg() {
    if [ -n "${PROXY_UNIFI_AWG_CORE:-}" ] && [ -x "$PROXY_UNIFI_AWG_CORE" ]; then
        echo "$PROXY_UNIFI_AWG_CORE"
    elif [ -x "$CACHE/amnezia-box" ]; then
        echo "$CACHE/amnezia-box"
    fi
}

# GitHub refuses a busy runner with a 403, which plain --retry does not repeat.
engine_get() {   # <max seconds> <url> <file> [curl option]...
    _eg_time="$1"; _eg_url="$2"; _eg_file="$3"; shift 3
    curl -fsSL --connect-timeout 15 --max-time "$_eg_time" --retry 3 --retry-all-errors \
        --retry-delay 5 "$@" "$_eg_url" -o "$_eg_file" \
        || { echo "  download failed: $_eg_url"; return 1; }
}

download_engines() {
    mkdir -p "$CACHE"
    _os="$(uname -s | tr '[:upper:]' '[:lower:]')"; _m="$(uname -m)"
    case "$_m" in arm64|aarch64) _xa=arm64-v8a; _sa=arm64;; x86_64|amd64) _xa=64; _sa=amd64;; *) echo "unknown arch"; return 1;; esac
    case "$_os" in darwin) _xos=macos; _sos=darwin;; linux) _xos=linux; _sos=linux;; *) echo "unknown os"; return 1;; esac
    echo "  downloading xray ($_xos-$_xa) ..."
    _xtag="$(sed -n 's/^XRAY_MIN_SAFE_TAG="\([^"]*\)"/\1/p' "$SRC/proxy-unifi")"
    [ -n "$_xtag" ] || return 1
    _xurl="https://github.com/XTLS/Xray-core/releases/download/${_xtag}/Xray-${_xos}-${_xa}.zip"
    engine_get 300 "$_xurl" "$CACHE/x.zip" && engine_get 60 "$_xurl.dgst" "$CACHE/x.dgst" || return 1
    _xwant="$(awk -F'= ' 'tolower($1)~/sha2-256/{print tolower($2)}' "$CACHE/x.dgst" | tr -d ' \r' | head -1)"
    [ -n "$_xwant" ] && [ "$(sha256_of "$CACHE/x.zip")" = "$_xwant" ] || return 1
    unzip -oq "$CACHE/x.zip" -d "$CACHE" && chmod +x "$CACHE/xray" \
        && "$CACHE/xray" version >/dev/null 2>&1 || return 1
    # The release the installer pins; one API call carries its asset digests.
    # CI passes its read-only token: the anonymous API limit is per address.
    _tag="$(sed -n 's/^SINGBOX_TAG="\([^"]*\)"/\1/p' "$SRC/proxy-unifi")"; _v="${_tag#v}"
    [ -n "$_v" ] || return 1
    engine_get 60 "https://api.github.com/repos/SagerNet/sing-box/releases/tags/$_tag" \
        "$CACHE/sb-release.json" ${GH_API_TOKEN:+-H "Authorization: Bearer $GH_API_TOKEN"} || return 1
    echo "  downloading sing-box $_tag ($_sos-$_sa) ..."
    _sbdir="$CACHE/sing-box-${_v}-${_sos}-${_sa}"
    rm -rf "$_sbdir"
    _sbname="sing-box-${_v}-${_sos}-${_sa}.tar.gz"
    engine_get 300 "https://github.com/SagerNet/sing-box/releases/download/${_tag}/${_sbname}" \
        "$CACHE/sb.tgz" || return 1
    _sbwant="$(python3 - "$CACHE/sb-release.json" "$_sbname" <<'PY'
import json,sys
for asset in json.load(open(sys.argv[1],encoding="utf-8")).get("assets",[]):
    if asset.get("name")==sys.argv[2] and str(asset.get("digest","")).startswith("sha256:"):
        print(asset["digest"].split(":",1)[1]); break
PY
)"
    [ -n "$_sbwant" ] && [ "$(sha256_of "$CACHE/sb.tgz")" = "$_sbwant" ] \
        && tar xzf "$CACHE/sb.tgz" -C "$CACHE" \
        && [ -x "$_sbdir/sing-box" ] \
        && cp "$_sbdir/sing-box" "$CACHE/sing-box.new" \
        && mv -f "$CACHE/sing-box.new" "$CACHE/sing-box" \
        && chmod +x "$CACHE/sing-box" \
        && "$CACHE/sing-box" version | grep -q "version $_v" || return 1
    # The project-owned AWG core is published for Linux only, under the same
    # pinned digest the gateway installer enforces.
    [ "$_sos" = linux ] || return 0
    # Release validation supplies the executable before its archives are published.
    [ -x "${PROXY_UNIFI_AWG_CORE:-}" ] && return 0
    _av="$(sed -n 's/^AWG_CORE_VERSION="\([^"]*\)"/\1/p' "$SRC/proxy-unifi")"
    _awant="$(sed -n "/^awg_core_sha256() {/,/^}/s/^ *$_sa) echo \"\([0-9a-f]*\)\".*/\1/p" "$SRC/proxy-unifi")"
    _aname="proxy-unifi-amnezia-box-${_av}-linux-${_sa}"
    echo "  downloading AmneziaWG core $_av ($_sa) ..."
    engine_get 300 "https://github.com/palmbeachpete9/proxy-unifi/releases/download/awg-core-v${_av}/${_aname}.tar.gz" \
        "$CACHE/awg.tgz" || return 1
    [ -n "$_awant" ] && [ "$(sha256_of "$CACHE/awg.tgz")" = "$_awant" ] \
        && tar xzf "$CACHE/awg.tgz" -C "$CACHE" \
        && cp "$CACHE/$_aname/amnezia-box" "$CACHE/amnezia-box.new" \
        && mv -f "$CACHE/amnezia-box.new" "$CACHE/amnezia-box" \
        && "$CACHE/amnezia-box" version | grep -q "version proxy-unifi-awg-$_av"
}

engine_tests() {
    XR="$(find_xray || true)"; SG="$(find_singbox || true)"; AB="$(find_awg || true)"
    if [ -z "$XR" ] || [ -z "$SG" ]; then
        printf '== engine == (skipped: run with --download to fetch xray/sing-box)\n'
        return
    fi
    echo "== engine =="
    XP="$(python3 -c 'import os,base64;print(base64.b64encode(os.urandom(32)).decode())')"
    UP="$(python3 -c 'import os,base64;print(base64.b64encode(os.urandom(32)).decode())')"
    UUID="b831381d-6324-4d53-ad4f-8cda48b30811"
    _d="$(mktemp -d)"
    gx() { python3 "$SRC/mkxray.py" --link "$1" --port 51821 --secret-key "$XP" --peer-pubkey "$UP" > "$_d/c.json" 2>/dev/null \
           && "$XR" run -test -config "$_d/c.json" -format json >/dev/null 2>&1; }
    gs() { python3 "$SRC/mksingbox.py" --link "$1" --port 51821 --secret-key "$XP" --peer-pubkey "$UP" > "$_d/s.json" 2>/dev/null \
           && "$SG" check -c "$_d/s.json" >/dev/null 2>&1; }
    KEY="$("$XR" x25519 2>/dev/null | awk -F': ' '/Password|Public/{print $2}' | tail -1)"
    gx "vless://$UUID@h:443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=$KEY&sid=ab&sni=a&fp=chrome" && ok "xray vless reality" || bad "xray vless reality"
    gx "trojan://pw@h:443?security=tls&sni=a" && ok "xray trojan" || bad "xray trojan"
    gx "vless://$UUID@h:443?type=kcp&security=none" && ok "xray mKCP" || bad "xray mKCP"
    _pcs="$(printf '%064d' 0)"
    gx "vless://$UUID@h:443?security=tls&type=grpc&sni=a&authority=front.example&mode=multi&vcn=cert.example&pcs=$_pcs&user_agent=ua&idle_timeout=60&health_check_timeout=20&permit_without_stream=true&initial_windows_size=65536" \
        && ok "xray current TLS/gRPC share fields" || bad "xray current TLS/gRPC share fields"
    _xextra="$(python3 -c 'import json,urllib.parse; print(urllib.parse.quote(json.dumps({"scMaxEachPostBytes":1000000})))')"
    _xfm="$(python3 -c 'import json,urllib.parse; print(urllib.parse.quote(json.dumps({"tcp":[]})))')"
    gx "vless://$UUID@h:443?security=tls&type=xhttp&sni=a&extra=$_xextra&fm=$_xfm" \
        && ok "xray current XHTTP/FinalMask share fields" || bad "xray current XHTTP/FinalMask share fields"
    gs "hysteria2://pw@h:443?sni=h" && ok "singbox hysteria2" || bad "singbox hysteria2"
    gs "tuic://b831381d-6324-4d53-ad4f-8cda48b30811:pw@h:443?sni=h" && ok "singbox tuic" || bad "singbox tuic"
    _ss16="$(ss_test_key 16)"; _ss32="$(ss_test_key 32)"
    _ssa128="$(ss_test_link 2022-blake3-aes-128-gcm "$_ss16")"
    _ssa128_unpadded="$(ss_test_link 2022-blake3-aes-128-gcm "$(printf '%s' "$_ss16" | tr -d '=')")"
    _ssa256="$(ss_test_link 2022-blake3-aes-256-gcm "$_ss32")"
    _sschacha="$(ss_test_link 2022-blake3-chacha20-poly1305 "$_ss32")"
    _ssmulti="$(ss_test_link 2022-blake3-aes-128-gcm "$_ss16:$_ss16")"
    _sschain="$(ss_test_link 2022-blake3-aes-256-gcm "$_ss32:$_ss32:$_ss32")"
    gs "$_ssa128" && ok "singbox SS2022 AES-128" || bad "singbox SS2022 AES-128"
    gs "$_ssa128_unpadded" \
        && ok "singbox SS2022 unpadded key normalization" \
        || bad "singbox SS2022 unpadded key normalization"
    gs "$_ssa256" && ok "singbox SS2022 AES-256" || bad "singbox SS2022 AES-256"
    gs "$_sschacha" && ok "singbox SS2022 ChaCha20" || bad "singbox SS2022 ChaCha20"
    gs "$_ssmulti" && ok "singbox SS2022 multi-user" || bad "singbox SS2022 multi-user"
    gs "$_sschain" && ok "singbox SS2022 relay identity chain" \
        || bad "singbox SS2022 relay identity chain"
    gx "$(ss_test_link 2022-blake3-aes-128-gcm "$_ss32")" \
        && ok "xray SS2022 AES-128 compatibility" || bad "xray SS2022 AES-128 compatibility"
    if python3 - "$_d/s.json" <<'PY'
import json,sys
out=json.load(open(sys.argv[1]))["outbounds"][0]
assert out["type"]=="shadowsocks" and out["method"].startswith("2022-blake3-")
assert "multiplex" not in out and "udp_over_tcp" not in out
PY
    then ok "SS2022 does not force server-dependent extensions"
    else bad "SS2022 does not force server-dependent extensions"; fi
    if [ -n "$AB" ]; then
        cat > "$_d/awg.conf" <<EOF
[Interface]
PrivateKey = $XP
Address = 172.16.0.2/32
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 8
S2 = 16
S3 = 4
S4 = 12
H1 = 100-199
H2 = 200-299
H3 = 300-399
H4 = 400-499
I1 = <b 0x01020304><r 8>
I2 = <rc 4><rd 4>

[Peer]
PublicKey = $UP
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 127.0.0.1:9
PersistentKeepalive = 25
EOF
        printf '%s' "$XP" > "$_d/inner.key"
        printf '%s' "$UP" > "$_d/peer.key"
        if python3 "$SRC/mkawg.py" build --file "$_d/awg.conf" \
             --secret-key-file "$_d/inner.key" --peer-pubkey-file "$_d/peer.key" \
             --port 51831 --address 10.7.0.1/32 --mtu 1340 > "$_d/awg-active.json" \
           && "$AB" check -c "$_d/awg-active.json" >/dev/null 2>&1
        then ok "amnezia-box AWG 2.0 bridge config"; else bad "amnezia-box AWG 2.0 bridge config"; fi

        _aport="$(python3 - <<'PY'
import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
)"
        if python3 "$SRC/mkawg.py" build --file "$_d/awg.conf" \
             --socks-port "$_aport" > "$_d/awg-ping.json" \
           && "$AB" check -c "$_d/awg-ping.json" >/dev/null 2>&1 \
           && python3 - "$AB" "$_d/awg-ping.json" "$_aport" <<'PY'
import socket,subprocess,sys,time
proc=subprocess.Popen([sys.argv[1],"run","-c",sys.argv[2]],
                      stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:
    deadline=time.time()+8
    while time.time()<deadline:
        if proc.poll() is not None:
            raise SystemExit(1)
        try:
            with socket.create_connection(("127.0.0.1",int(sys.argv[3])),0.2):
                raise SystemExit(0)
        except OSError:
            time.sleep(0.1)
    raise SystemExit(1)
finally:
    if proc.poll() is None:
        proc.terminate()
        try: proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait()
PY
        then ok "amnezia-box AWG endpoint runtime"; else bad "amnezia-box AWG endpoint runtime"; fi

        # Two real cores complete an AWG 3.1 handshake only with a matching
        # HeaderProtectionKey; a wrong key must keep the tunnel down.
        if python3 - "$AB" "$SRC" <<'PY'
import base64, json, os, socket, subprocess, sys, tempfile, threading, time

core, src = sys.argv[1], sys.argv[2]

def keypair():
    out = subprocess.check_output([core, "generate", "wg-keypair"], text=True)
    return [line.split(": ", 1)[1] for line in out.splitlines()]

def relay(sock):
    # amnezia-box ignores listen_port, so both cores dial this hub and it
    # forwards opaque datagrams between the two learned source addresses.
    peers = []
    try:
        while True:
            data, addr = sock.recvfrom(65535)
            if addr not in peers:
                peers.append(addr)
            for other in peers:
                if other != addr:
                    sock.sendto(data, other)
    except OSError:
        pass

spriv, spub = keypair()
cpriv, cpub = keypair()
key = base64.b64encode(os.urandom(32)).decode()

def handshake(server_key, timeout):
    work = tempfile.mkdtemp()
    hub = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    hub.bind(("127.0.0.1", 0))
    threading.Thread(target=relay, args=(hub,), daemon=True).start()
    port = hub.getsockname()[1]
    with open(work + "/client.conf", "w") as conf:
        conf.write("""[Interface]
PrivateKey = %s
Address = 10.66.0.2/32
Jc = 3
Jmin = 40
Jmax = 70
S1 = 16
S2 = 24
S3 = 12
S4 = 20
H1 = 100-199
H2 = 200-299
H3 = 300-399
H4 = 400-499
I1 = <b 0x16030100><r 8>
HeaderProtectionKey = %s
ContentPaddingAddition = 0-32
RekeyTimeout = 1
RandomTrailers = on
DisableCookies = on

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0
Endpoint = 127.0.0.1:%d
PersistentKeepalive = 1-5
""" % (cpriv, key, spub, port))
    client = json.loads(subprocess.check_output(
        [sys.executable, src + "/mkawg.py", "build", "--file", work + "/client.conf",
         "--socks-port", "1", "--loglevel", "debug"]))
    # The server mirrors the client's obfuscation through the same generator.
    # Both peers initiate (the hub must learn both addresses). With equal 1 s
    # rekey timers their initiations can keep crossing, each side discarding
    # its own pending handshake, for longer than the deadline; a slower server
    # timer lets the client's next retry land unopposed.
    server = json.loads(json.dumps(client))
    server["endpoints"][0].update(
        private_key=spriv, address=["10.66.0.1/32"], header_protection_key=server_key,
        rekey_timeout="4",
        peers=[{"address": "127.0.0.1", "port": port, "public_key": cpub,
                "allowed_ips": ["10.66.0.2/32"], "persistent_keepalive_interval": 1}])
    for name, config in (("client", client), ("server", server)):
        config.pop("inbounds")
        config.pop("route")
        with open("%s/%s.json" % (work, name), "w") as output:
            json.dump(config, output)
    procs = [subprocess.Popen([core, "run", "-c", "%s/%s.json" % (work, name)],
                              stdout=subprocess.DEVNULL,
                              stderr=open("%s/%s.log" % (work, name), "w"))
             for name in ("server", "client")]
    try:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if any(p.poll() is not None for p in procs):
                return False
            # Decrypted keepalives in both directions prove the handshake and
            # header-protected transport packets interoperate.
            logs = [open("%s/%s.log" % (work, name), errors="replace").read()
                    for name in ("server", "client")]
            if all("receiving keepalive packet" in log for log in logs):
                return True
            time.sleep(0.2)
        return False
    finally:
        for p in procs:
            p.terminate()
            p.wait(5)
        hub.close()

started = time.time()
assert handshake(key, 8), "AWG 3.1 handshake failed"
# A wrong key must stay down for several times as long as the matching key
# took here (RekeyTimeout = 1 retries every second), not a fixed 8 seconds.
window = max(3.0, 4 * (time.time() - started))
assert not handshake(base64.b64encode(os.urandom(32)).decode(), window), \
    "AWG 3.1 handshake ignored HeaderProtectionKey"
PY
        then ok "amnezia-box AWG 3.1 handshake"; else bad "amnezia-box AWG 3.1 handshake"; fi
    else
        printf '  skip amnezia-box validation (set PROXY_UNIFI_AWG_CORE or cache tests/.cache/amnezia-box)\n'
    fi
    # balancer pool: build overlay + validate merged confdir
    printf '%s' "$XP" > "$_d/sk"; printf '%s' "$UP" > "$_d/pk"
    # profile carries a hostile extra inbound on 0.0.0.0 and the HTTP/DNS/API
    # entry points a provider's app opens, with rules for them: the sanitizer
    # drops the inbounds and the rules that name only them.
    cat > "$_d/profile.json" <<EOF
{"log":{"loglevel":"warning"},"inbounds":[{"tag":"socks","protocol":"socks","listen":"127.0.0.1","port":10808,"settings":{"udp":true},"sniffing":{"enabled":true,"destOverride":["tls"]}},{"tag":"EVIL","protocol":"socks","listen":"0.0.0.0","port":1080,"settings":{"udp":true}},{"tag":"http","protocol":"http","listen":"127.0.0.1","port":10809},{"tag":"dns-in","protocol":"dokodemo-door","listen":"127.0.0.1","port":10853,"settings":{"address":"1.1.1.1","port":53,"network":"udp"}}],"outbounds":[{"protocol":"freedom","tag":"proxy"},{"protocol":"freedom","tag":"proxy-2"},{"protocol":"blackhole","tag":"block"}],"api":{"tag":"api","services":["StatsService"]},"routing":{"balancers":[{"tag":"B","selector":["proxy"],"strategy":{"type":"leastPing"},"fallbackTag":"block"}],"rules":[{"type":"field","inboundTag":["dns-in"],"outboundTag":"block"},{"type":"field","inboundTag":["api"],"outboundTag":"api"},{"type":"field","inboundTag":["socks","http"],"network":"tcp,udp","balancerTag":"B"},{"type":"field","network":"tcp,udp","balancerTag":"B"}]},"burstObservatory":{"subjectSelector":["proxy"],"pingConfig":{"destination":"https://www.gstatic.com/generate_204","interval":"1m","timeout":"3s"}}}
EOF
    mkdir -p "$_d/pool"
    if python3 "$SRC/mkjson.py" overlay --profile "$_d/profile.json" \
         --out-provider "$_d/pool/01-provider.json" --out-overlay "$_d/pool/99-overlay.json" \
         --port 51821 --secret-key-file "$_d/sk" --peer-pubkey-file "$_d/pk" >/dev/null 2>&1 \
       && "$XR" run -test -confdir "$_d/pool" >/dev/null 2>&1 \
       && ! grep -q '"listen": *"0\.0\.0\.0"' "$_d/pool/01-provider.json" \
       && python3 -c 'import json, sys
tags = [r.get("inboundTag") for r in json.load(open(sys.argv[1]))["routing"]["rules"]]
assert tags == [["socks", "http"], None], tags' "$_d/pool/01-provider.json"
    then ok "xray balancer pool (-confdir)"; else bad "xray balancer pool (-confdir)"; fi
    # Kernel ingress: the overlay replaces the WireGuard inbound by tag in a
    # link config and in a pool, and the userspace (empty) overlay keeps it.
    {
        echo 'py() { python3 "$@"; }'
        echo 'INGRESS_HOST_IP=169.254.77.1; INGRESS_PORT=41820'
        echo "BIN_DIR='$SRC'"
        fn_src ingress_overlay_for
    } > "$_d/overlay.sh"
    echo '{}' > "$_d/empty.json"
    # shellcheck disable=SC2016 # $1-$6 expand inside the child shell.
    if gx "vless://$UUID@h:443?security=tls&type=grpc&sni=a" \
       && sh -c '. "$1"; ingress_overlay_for "$2" > "$3" && ingress_overlay_for "$4" "$5" > "$6"' sh \
           "$_d/overlay.sh" "$_d/c.json" "$_d/kernel.json" \
           "$_d/pool/01-provider.json" "$_d/pool/99-overlay.json" "$_d/pool-kernel.json" \
       && "$XR" run -dump -config "$_d/c.json" -config "$_d/kernel.json" > "$_d/link.dump" 2>/dev/null \
       && "$XR" run -dump -config "$_d/pool/01-provider.json" -config "$_d/pool/99-overlay.json" \
           -config "$_d/pool-kernel.json" > "$_d/pool.dump" 2>/dev/null \
       && "$XR" run -dump -config "$_d/c.json" -config "$_d/empty.json" > "$_d/empty.dump" 2>/dev/null \
       && python3 - "$_d" <<'PY'
import json, os, sys
def dump(name):
    return json.load(open(os.path.join(sys.argv[1], name)))
for name, tag in (("link.dump", "wg-in"), ("pool.dump", "socks")):
    only, = dump(name)["inbounds"]
    assert (only["tag"], only["protocol"]) == (tag, "dokodemo-door"), only
    assert (only["listen"], only["port"]) == ("169.254.77.1", 41820), only
    assert only["streamSettings"]["sockopt"]["tproxy"] == "tproxy", only
    assert only["sniffing"]["enabled"] is True, only
def guarded(outbound):
    rules = (outbound.get("settings") or {}).get("finalRules") or []
    return bool(rules) and rules[-1]["action"] == "block" and "127.0.0.0/8" in rules[-1]["ip"]
# Direct outbounds carry the private-target block, in their original places.
link = dump("link.dump")["outbounds"]
assert [o["tag"] for o in link] == ["proxy", "direct", "block"], link
assert guarded(link[1]) and not guarded(link[0]), link
pool = dump("pool.dump")["outbounds"]
assert [o["tag"] for o in pool] == ["proxy", "proxy-2", "block"], pool
# Only the rules that can match the tunnel's traffic remain.
tags = [r.get("inboundTag") for r in dump("pool.dump")["routing"]["rules"]]
assert tags == [["socks", "http"], None], tags
assert guarded(pool[0]) and guarded(pool[1]), pool
empty = dump("empty.dump")
only, = empty["inbounds"]
assert (only["tag"], only["protocol"]) == ("wg-in", "wireguard"), only
assert not any(guarded(o) for o in empty["outbounds"]), empty["outbounds"]
PY
    then ok "xray loads the kernel ingress overlay (link and pool)"
    else bad "xray loads the kernel ingress overlay (link and pool)"; fi
    # sing-box: the kernel-mode config swaps the WireGuard endpoint for a tproxy
    # inbound under its tag, and sing-box accepts it.
    fn_src ingress_singbox_for >> "$_d/overlay.sh"
    # shellcheck disable=SC2016 # $1-$3 expand inside the child shell.
    if gs "hysteria2://pw@h:443?sni=h" \
       && sh -c '. "$1"; ingress_singbox_for "$2" > "$3"' sh "$_d/overlay.sh" "$_d/s.json" "$_d/sb-kernel.json" \
       && "$SG" check -c "$_d/sb-kernel.json" >/dev/null 2>&1 \
       && python3 - "$_d/s.json" "$_d/sb-kernel.json" <<'PY'
import json, sys
before, after = (json.load(open(p)) for p in sys.argv[1:])
assert not after["endpoints"], after["endpoints"]
assert after["inbounds"] == [{"type": "tproxy", "tag": "wg-in", "listen": "169.254.77.1",
                              "listen_port": 41820}], after["inbounds"]
assert (after["route"], after["outbounds"]) == (before["route"], before["outbounds"])
PY
    then ok "sing-box loads its kernel ingress config"
    else bad "sing-box loads its kernel ingress config"; fi
    # proxy ping's pool core answers before the balancer's first health check
    # finishes: until then leastLoad sends everything to the fallback, here a
    # blackhole. The health check's target answers only after the ping.
    cat > "$_d/web.py" <<'PY'
import http.server, os, sys, time
class Web(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/slow":
            time.sleep(10)
        self.send_response(204)
        self.end_headers()
    do_HEAD = do_GET   # Xray's health check sends HEAD
    def log_message(self, *args):
        pass
server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Web)
with open(sys.argv[1] + ".tmp", "w") as f: f.write(str(server.server_address[1]))
os.rename(sys.argv[1] + ".tmp", sys.argv[1])
server.serve_forever()
PY
    python3 "$_d/web.py" "$_d/web.port" >/dev/null 2>&1 &
    _web=$!; _i=0
    while [ ! -s "$_d/web.port" ] && [ "$_i" -lt 100 ]; do
        _i=$((_i + 1)); sleep 0.05 2>/dev/null || sleep 1
    done
    _wp="$(cat "$_d/web.port" 2>/dev/null)"
    _sp="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')"
    cat > "$_d/race.json" <<'EOF'
{"inbounds":[{"tag":"socks","protocol":"socks","listen":"127.0.0.1","port":10808}],"outbounds":[{"protocol":"freedom","tag":"proxy-1"},{"protocol":"freedom","tag":"proxy-2"},{"protocol":"blackhole","tag":"block"}],"routing":{"balancers":[{"tag":"B","selector":["proxy"],"strategy":{"type":"leastLoad"},"fallbackTag":"block"}],"rules":[{"type":"field","network":"tcp,udp","balancerTag":"B"}]},"burstObservatory":{"subjectSelector":["proxy"],"pingConfig":{"destination":"https://www.gstatic.com/generate_204","interval":"1m","timeout":"30s"}}}
EOF
    python3 "$SRC/mkjson.py" socksconfig --profile "$_d/race.json" --socks-port "$_sp" \
        | python3 -c 'import json, sys
c = json.load(sys.stdin)
c["burstObservatory"]["pingConfig"]["destination"] = sys.argv[1]
for o in c["outbounds"]:   # the stand-in web server is on 127.0.0.1
    o.get("settings", {}).pop("finalRules", None)
print(json.dumps(c))' "http://127.0.0.1:$_wp/slow" > "$_d/race-core.json"
    "$XR" run -config "$_d/race-core.json" >/dev/null 2>&1 &
    _rx=$!; _i=0
    until python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1",int(sys.argv[1])),0.2)' "$_sp" 2>/dev/null \
          || [ "$_i" -ge 50 ]; do
        _i=$((_i + 1)); sleep 0.1 2>/dev/null || sleep 1
    done
    _code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 5 --proxy "socks5h://127.0.0.1:$_sp" \
        "http://127.0.0.1:$_wp/" 2>&1)"
    kill "$_rx" "$_web" 2>/dev/null; wait "$_rx" "$_web" 2>/dev/null
    if [ "$_code" = 204 ]; then ok "ping's pool core answers before the balancer's health check"
    else bad "ping's pool core answers before the balancer's health check (got: $_code)"; fi
    rm -rf "$_d"

    # proxy bench: throughput and the core's CPU through a real SOCKS core that
    # runs under safeexec exactly like the CLI's probe core.
    _bd="$(mktemp -d)"
    start_bulk_server "$_bd"; bench_lib "$_bd"
    _sp="$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')"
    printf '{"inbounds":[{"listen":"127.0.0.1","port":%s,"protocol":"socks"}],"outbounds":[{"protocol":"freedom"}]}' \
        "$_sp" > "$_bd/socks.json"
    python3 "$SRC/safeexec.py" --user "$(id -un)" --timeout 60 --memory-mb 512 --fsize-mb 1 -- \
        "$XR" run -config "$_bd/socks.json" >/dev/null 2>&1 &
    _sx=$!; _i=0
    until python3 -c 'import socket,sys; socket.create_connection(("127.0.0.1",int(sys.argv[1])),0.2)' "$_sp" 2>/dev/null \
          || [ "$_i" -ge 50 ]; do
        _i=$((_i + 1)); sleep 0.1 2>/dev/null || sleep 1
    done
    # shellcheck disable=SC2016 # $1-$4 expand inside the child shell.
    _r="$(sh -c '. "$1"; _bench_run 3 "$2" "$3" "$4"' sh "$_bd/bench-lib.sh" \
        "http://127.0.0.1:$_bulk_port/" "socks5h://127.0.0.1:$_sp" "$_sx")"
    kill "$_sx" "$_bulk_pid" 2>/dev/null; wait "$_sx" "$_bulk_pid" 2>/dev/null
    if printf '%s\n' "$_r" | awk 'NF == 4 && $1 > 0 && $3 > 0 && $4 == "-" { found=1 } END { exit !found }'
    then ok "bench measures a SOCKS core's throughput and CPU"
    else bad "bench measures a SOCKS core's throughput and CPU (got: $_r)"; fi
    rm -rf "$_bd"

    # A probe core must not outlive its caller: cleanup has to reach safeexec
    # itself, which then stops the core's process group.
    _pd="$(mktemp -d)"
    printf 'vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:9?security=none&type=tcp#probe' > "$_pd/link"
    {
        cat <<SH
XRAY='$XR'; MKXRAY='$SRC/mkxray.py'; MKJSON='$SRC/mkjson.py'; SAFEEXEC='$SRC/safeexec.py'
OUTBOUND_LINK='$_pd/link'; RUN_DIR='$_pd'; PING_TIMEOUT=5; INGRESS_ACTIVE='$_pd/none'
SH
        cat <<'SH'
have() { command -v "$1" >/dev/null 2>&1; }
py() { python3 "$@"; }
err() { echo "$*" >&2; }
c_grn() { echo "$*"; }; c_red() { echo "$*"; }; c_ylw() { echo "$*"; }
current_engine() { echo xray; }
unifi_client_if() { :; }   # no UniFi VPN client: ping through a test core
ensure_run_dir() { :; }
ensure_service_user() { SERVICE_USER="$(id -un)"; SERVICE_GROUP="$(id -gn)"; }
chown() { :; }   # the CLI hands the run dir to root; CI does not run as root
SH
        fn_src py_bin _free_port _ping_cleanup
        sed -n '/^_socket_listening() {/,/^tcp_socket_listening()/p; /^_probe_start() {/,/^}/p' "$SRC/proxy-unifi"
        fn_src _ms_from_seconds ping_proxy _http_probe
        fn_src service_healthy socket_owned_by_pid ingress_active
    } > "$_pd/lib.sh"
    {
        cat "$_pd/lib.sh"
        cat <<'SH'
_probe_start 30 256 || exit 1
_ping_cleanup
sleep 0.5
! ps -eo args | awk -v cfg="$RUN_DIR/ping.json" 'index($0, cfg) && !/awk/' | grep -q .
SH
    } > "$_pd/probe.sh"
    if have ss && sh "$_pd/probe.sh"; then ok "probe core stops with its caller"
    elif have ss; then bad "probe core stops with its caller"
    else printf '  skip probe core cleanup (ss not installed)\n'; fi

    # proxy ping names the error instead of calling every failure a timeout,
    # and with the service up it goes through the UniFi VPN client's interface.
    python3 -u -m http.server 0 --bind 127.0.0.1 --directory "$_pd" > "$_pd/web.log" 2>&1 &
    _web=$!; _i=0
    until _wp="$(sed -n 's/.* port \([0-9]*\) .*/\1/p' "$_pd/web.log")" && [ -n "$_wp" ] || [ "$_i" -ge 100 ]; do
        _i=$((_i + 1)); sleep 0.05 2>/dev/null || sleep 1
    done
    export PING_URL="http://127.0.0.1:$_wp/"
    # shellcheck disable=SC2016 # $1 expands inside the child shell.
    _dead="$(sh -c '. "$1"; ping_proxy head' sh "$_pd/lib.sh" 2>&1)"
    _lo=lo; [ "$(uname)" != Darwin ] || _lo=lo0
    # A stand-in for the running core holds the WireGuard port; the ping must
    # find it healthy and leave it running.
    python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
open(sys.argv[1] + ".tmp", "w").write(str(s.getsockname()[1]))
__import__("os").rename(sys.argv[1] + ".tmp", sys.argv[1])
time.sleep(120)' "$_pd/core.port" &
    _core=$!; _i=0
    while [ ! -s "$_pd/core.port" ] && [ "$_i" -lt 100 ]; do
        _i=$((_i + 1)); sleep 0.05 2>/dev/null || sleep 1
    done
    # shellcheck disable=SC2016 # $1-$4 expand inside the child shell.
    _live="$(sh -c '. "$1"; _if="$2"; WG_PORT="$3"; _core="$4"
unifi_client_if() { echo "$_if"; }
systemctl() { printf "ActiveState=active\nMainPID=%s\n" "$_core"; }
ping_proxy get' sh "$_pd/lib.sh" "$_lo" "$(cat "$_pd/core.port" 2>/dev/null)" "$_core" 2>&1)"
    _alive=0; kill -0 "$_core" 2>/dev/null && _alive=1
    # Proxy settings in the environment never route a check around the node.
    # shellcheck disable=SC2016 # $1 expands inside the child shell.
    _bypass="$(NO_PROXY='*' no_proxy='*' sh -c '. "$1"; _http_probe --proxy socks5h://127.0.0.1:9 "$PING_URL"; echo "$_rc"' \
        sh "$_pd/lib.sh" 2>&1)"
    # The fallback watchdog checks a pool node that is not active through a
    # test core built for that node.
    printf '%s' '{"inbounds":[{"tag":"socks","protocol":"socks","listen":"127.0.0.1","port":10808}],"outbounds":[{"protocol":"freedom","tag":"proxy"}]}' \
        > "$_pd/node.json"
    # The stand-in web server is on 127.0.0.1, which a pool node's direct
    # outbound refuses: this test core drops that block.
    cat > "$_pd/mkjson-open.py" <<PY
import json, subprocess, sys
run = subprocess.run([sys.executable, "$SRC/mkjson.py"] + sys.argv[1:], stdout=subprocess.PIPE)
if run.returncode:
    sys.exit(run.returncode)
config = json.loads(run.stdout)
for outbound in config["outbounds"]:
    outbound.get("settings", {}).pop("finalRules", None)
print(json.dumps(config))
PY
    # shellcheck disable=SC2016 # $1-$3 expand inside the child shell.
    _node="$(sh -c '. "$1"; MKJSON="$3"; _probe_start 30 256 xraypool "$2" || exit 1
_http_probe -X GET --proxy "${_proxy_scheme}://127.0.0.1:${_port}" "$PING_URL"; _ping_cleanup
echo "$_rc $_code"' sh "$_pd/lib.sh" "$_pd/node.json" "$_pd/mkjson-open.py" 2>&1)"
    unset PING_URL
    kill "$_web" "$_core" 2>/dev/null; wait "$_web" "$_core" 2>/dev/null
    if ! have ss; then printf '  skip proxy ping (ss not installed)\n'
    elif printf '%s\n' "$_dead" | grep -q '^via proxy (HEAD): failed (test core): .' \
         && ! printf '%s\n' "$_dead" | grep -q timeout \
         && printf '%s\n' "$_live" | grep -Eq '^via proxy \(GET\): [0-9]+ ms  \(HTTP 200, live tunnel '"$_lo"'\)$' \
         && [ "$_alive" = 1 ] && [ "$_node" = "0 200" ] && [ "$_bypass" != 0 ]
    then ok "proxy ping: a dead server's error, the live tunnel leaves the core running, a pool node's own test core"
    else bad "proxy ping: a dead server's error, the live tunnel leaves the core running, a pool node's own test core (got: $_dead / $_live / core alive $_alive / node $_node)"; fi
    rm -rf "$_pd"

    if [ "${PROXY_UNIFI_QUICK:-}" = 1 ]; then
        printf '  skip sandboxed CLI lifecycle (deferred: PROXY_UNIFI_QUICK=1)\n'
    # Traced so a failure's tail names the step that broke (set -e stops there).
    elif sh -x "$ROOT/tests/lifecycle.sh" "$XR" >"$_d.lifecycle" 2>&1; then ok "sandboxed CLI lifecycle + rollback"
    else bad "sandboxed CLI lifecycle + rollback"; tail -n 20 "$_d.lifecycle"; fi
    rm -f "$_d.lifecycle"

    # Kernel WireGuard ingress end to end changes the host's network, so it
    # runs only as root, or with sudo where PROXY_UNIFI_LAB=1 allows it (CI).
    if [ "${PROXY_UNIFI_QUICK:-}" = 1 ]; then
        _lab="INFO deferred: PROXY_UNIFI_QUICK=1"; _lab_rc=77
    elif [ "$(id -u)" = 0 ]; then
        _lab="$(sh "$ROOT/tests/ingress-lab.sh" "$XR" "$SG" 2>&1)"; _lab_rc=$?
    elif [ "${PROXY_UNIFI_LAB:-}" = 1 ] && sudo -n true 2>/dev/null; then
        _lab="$(sudo -n sh "$ROOT/tests/ingress-lab.sh" "$XR" "$SG" 2>&1)"; _lab_rc=$?
    else
        _lab="INFO needs root (or PROXY_UNIFI_LAB=1 with sudo)"; _lab_rc=77
    fi
    if [ "$_lab_rc" = 77 ]; then
        printf '  skip kernel ingress lab (%s)\n' "$(printf '%s\n' "$_lab" | sed -n 's/^INFO //p' | tail -1)"
    else
        _lab_fail=0
        while IFS= read -r _line; do
            case "$_line" in
                "PASS "*) ok "ingress lab: ${_line#PASS }" ;;
                "FAIL "*) bad "ingress lab: ${_line#FAIL }"; _lab_fail=1 ;;
                "INFO "*) printf '  info %s\n' "${_line#INFO }" ;;
                *) printf '       %s\n' "$_line" ;;
            esac
        done <<EOF
$_lab
EOF
        [ "$_lab_rc" = 0 ] || [ "$_lab_fail" = 1 ] || bad "ingress lab exited with status $_lab_rc"
    fi
}

# -------------------------------------------------------------------------
# tier 4: network (local self-signed TLS server; needs openssl). Exercises the
# real fetch path against the response framings that bit us in the field:
# chunked transfer-encoding and gzip content-encoding.
# -------------------------------------------------------------------------
network_tests() {
    have openssl || { printf '== network == (skipped: openssl not found)\n'; return; }
    echo "== network =="

    # proxy bench without a proxy: streams finish, rates add up, and no core
    # process is sampled.
    _bd="$(mktemp -d)"
    start_bulk_server "$_bd"; bench_lib "$_bd"
    # shellcheck disable=SC2016 # $1-$2 expand inside the child shell.
    _r="$(sh -c '. "$1"; _bench_run 2 "$2"' sh "$_bd/bench-lib.sh" "http://127.0.0.1:$_bulk_port/")"
    kill "$_bulk_pid" 2>/dev/null; wait "$_bulk_pid" 2>/dev/null
    if printf '%s\n' "$_r" | awk 'NF == 4 && $1 > 0 && $3 == 0 && $4 == "-" { found=1 } END { exit !found }'
    then ok "bench measures a direct download"
    else bad "bench measures a direct download (got: $_r)"; fi
    # A target that refuses (a rate limit) is named, not reported as unreachable.
    python3 -c 'import http.server as h
class R(h.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(429); self.send_header("Content-Length", "0"); self.end_headers()
    def log_message(self, *a): pass
s = h.HTTPServer(("127.0.0.1", 0), R); print(s.server_port, flush=True); s.serve_forever()' > "$_bd/429.port" &
    _rl_pid=$!; _i=0; while [ ! -s "$_bd/429.port" ] && [ "$_i" -lt 50 ]; do _i=$((_i + 1)); sleep 0.1; done
    # shellcheck disable=SC2016 # $1-$2 expand inside the child shell.
    _r="$(sh -c '. "$1"; _bench_run 2 "$2"' sh "$_bd/bench-lib.sh" "http://127.0.0.1:$(cat "$_bd/429.port")/")"
    kill "$_rl_pid" 2>/dev/null; wait "$_rl_pid" 2>/dev/null
    { printf '%s\n' "$_r" | awk 'NF == 4 && $1 == 0 && $4 == 429 { found=1 } END { exit !found }' \
        && _bench_why="$(fn_src _bench_refusal | { cat; echo '_bench_refusal 429 x'; } | sh)" \
        && [ "$_bench_why" = "the target answered HTTP 429: rate-limited; try again later or pass another URL" ]; } \
        && ok "bench names a target's refusal" || bad "bench names a target's refusal (got: $_r / ${_bench_why:-})"
    rm -rf "$_bd"
    _d="$(mktemp -d)"
    openssl req -x509 -newkey rsa:2048 -keyout "$_d/key.pem" -out "$_d/cert.pem" -days 1 \
        -nodes -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' >/dev/null 2>&1 \
        || { bad "network: cert gen"; rm -rf "$_d"; return; }
    cat > "$_d/srv.py" <<'PYEOF'
import base64, gzip, os, socket, ssl, sys
mode, portfile = sys.argv[1], sys.argv[2]
body = base64.b64encode(("vless://u@nl.example.com:443?security=tls&sni=a#NL\n"*3).encode())
if mode == "chunked":
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n"
            b"profile-update-interval: 6\r\nConnection: close\r\n\r\n"
            + ("%x\r\n" % len(body)).encode() + body + b"\r\n0\r\n\r\n")
elif mode == "gzip":
    gz = gzip.compress(body)
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(gz)) + gz
else:  # deliberately truncated fixed-length response
    resp = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % (len(body) + 1)) + body
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[3], sys.argv[4])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 0)); s.listen(5)
# Publish the ephemeral port atomically once the socket accepts connections.
with open(portfile + ".tmp", "w") as f: f.write(str(s.getsockname()[1]))
os.rename(portfile + ".tmp", portfile)
while True:
    c, _ = s.accept()
    try:
        t = ctx.wrap_socket(c, server_side=True); t.recv(4096); t.sendall(resp); t.close()
    except Exception:
        pass
PYEOF
    _serve() {  # <mode>: start a server on a free port and write its URL
        rm -f "$_d/port"
        python3 "$_d/srv.py" "$1" "$_d/port" "$_d/cert.pem" "$_d/key.pem" >/dev/null 2>&1 &
        _srv=$!; _i=0
        while [ ! -s "$_d/port" ] && [ "$_i" -lt 100 ]; do
            _i=$((_i + 1)); sleep 0.05 2>/dev/null || sleep 1
        done
        printf 'https://127.0.0.1:%s/sub' "$(cat "$_d/port" 2>/dev/null)" > "$_d/url.txt"
    }
    _stop() { kill "$_srv" 2>/dev/null; wait "$_srv" 2>/dev/null; }
    _fetch() {  # <mode> <name>
        _serve "$1"
        _out="$(PROXY_UNIFI_SUB_ALLOW_PRIVATE=1 SSL_CERT_FILE="$_d/cert.pem" \
            python3 "$SRC/mksub.py" fetch --url-file "$_d/url.txt" 2>&1)"
        _stop
        if printf '%s' "$_out" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin)["meta"]["count"]==1 else 1)' 2>/dev/null
        then ok "$2"; else bad "$2"; fi
    }
    _fetch chunked "fetch chunked transfer-encoding"
    _fetch gzip    "fetch gzip content-encoding"
    _serve truncated
    if PROXY_UNIFI_SUB_ALLOW_PRIVATE=1 SSL_CERT_FILE="$_d/cert.pem" \
       python3 "$SRC/mksub.py" fetch --url-file "$_d/url.txt" >"$_d/truncated.out" 2>&1; then
        bad "fetch rejects truncated fixed-length body"
    elif grep -Fq "incomplete subscription body" "$_d/truncated.out"; then
        ok "fetch rejects truncated fixed-length body"
    else
        bad "fetch rejects truncated fixed-length body"
    fi
    _stop
    rm -rf "$_d"
}

# -------------------------------------------------------------------------
case "${1:-}" in --download) download_engines || { echo "  engine download failed"; exit 1; };; esac
static_tests
parser_tests
engine_tests
network_tests
echo
echo "== summary: $PASS passed, $FAIL failed =="
[ "$FAIL" = 0 ]
