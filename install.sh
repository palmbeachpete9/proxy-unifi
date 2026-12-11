#!/bin/sh
# install.sh - installer for proxy-unifi on UniFi Cloud Gateways / UniFi OS devices.
#
# Usage (on the gateway, via SSH as root):
#   curl -fsSL https://raw.githubusercontent.com/palmbeachpete9/proxy-unifi/main/install.sh | sh
# or, from a local clone:
#   ./install.sh
#
# It installs the persistent package under /data/proxy-unifi, downloads xray-core,
# wires up the unifi-common boot hook, and installs the systemd service.
set -eu
umask 077

PROJECT_REPO="palmbeachpete9/proxy-unifi"
# The branch this installer belongs to.
# PROXY_UNIFI_COMMIT pins the run to one commit of it, as the CLI's updates do.
BRANCH="${PROXY_UNIFI_BRANCH:-main}"
REPO_RAW="${PROXY_UNIFI_RAW:-https://raw.githubusercontent.com/$PROJECT_REPO/$BRANCH}"
ROOT="/data/proxy-unifi"
BIN_DIR="$ROOT/bin"
ONBOOT_DIR="/data/on_boot.d"
ONBOOT_DST="$ONBOOT_DIR/15-proxy-unifi.sh"
KERNEL_INGRESS_MARKER="/run/proxy-unifi/kernel-ingress"   # the CLI's INGRESS_ACTIVE
GW_ROUTES_MARKER="/run/proxy-unifi/gw-routes"

red() { printf '\033[31m%s\033[0m\n' "$*"; }
grn() { printf '\033[32m%s\033[0m\n' "$*"; }

[ "$(id -u)" = "0" ] || { red "Run as root (SSH into the gateway as 'root')."; exit 1; }
[ -d /data ] || { red "/data not found - this doesn't look like a UniFi OS device."; exit 1; }

# Keep staging on /data, the same filesystem as the live package, so final
# renames are atomic. The signal trap terminates the active mutator first.
WORKDIR="$(mktemp -d "/data/.proxy-unifi-install.XXXXXX")" || { echo "could not create temp dir" >&2; exit 1; }
chmod 700 "$WORKDIR" 2>/dev/null || true
LOG="$WORKDIR/install.log"
ACTIVE_PID=""
LOCK_DIR="$ROOT/.lock"
PROMOTION_MARKER="$WORKDIR/promotion-active"
PROMOTION_BACKUP="$WORKDIR/bin-backup"
SERVICE_STATE_BACKUP="$WORKDIR/service-state-backup"
SERVICE_STATE_MARKER="$WORKDIR/service-state-active"
# Every installed program file (on_boot.sh is handled apart) and systemd unit.
SCRIPTS="proxy-unifi mkxray.py mksingbox.py mksub.py mkawg.py mkjson.py mkfallback.py proxylib.py safeexec.py"
# The auto-update service is left out: an update runs inside it, and restoring
# its state would start the unit that is waiting for this installer.
UNITS="proxy-unifi.service proxy-unifi-refresh.service proxy-unifi-refresh.timer proxy-unifi-guard.service
       proxy-unifi-guard.timer proxy-unifi-fallback.service proxy-unifi-fallback.timer
       proxy-unifi-autoupdate.timer"

snapshot_service_state() {
    mkdir -p "$SERVICE_STATE_BACKUP"
    for _unit in $UNITS; do
        if [ -e "/etc/systemd/system/$_unit" ]; then
            : > "$SERVICE_STATE_BACKUP/$_unit.present"
            cp -p "/etc/systemd/system/$_unit" "$SERVICE_STATE_BACKUP/$_unit" || return 1
        fi
        if systemctl is-active --quiet "$_unit" 2>/dev/null; then : > "$SERVICE_STATE_BACKUP/$_unit.active"; fi
        if systemctl is-enabled --quiet "$_unit" 2>/dev/null; then : > "$SERVICE_STATE_BACKUP/$_unit.enabled"; fi
    done
    : > "$SERVICE_STATE_BACKUP/snapshotted"
    : > "$SERVICE_STATE_MARKER"
}

restore_service_state() {
    [ -f "$SERVICE_STATE_MARKER" ] || return 0
    [ -f "$SERVICE_STATE_BACKUP/snapshotted" ] || return 0
    # Put every previous unit file back first: systemd must load those, not
    # the ones of the version being rolled back.
    for _unit in $UNITS; do
        if [ ! -f "$SERVICE_STATE_BACKUP/$_unit.present" ]; then
            systemctl disable --now "$_unit" >/dev/null 2>&1 || true
            rm -f "/etc/systemd/system/$_unit"
            continue
        fi
        cp -p "$SERVICE_STATE_BACKUP/$_unit" "/etc/systemd/system/$_unit" || return 1
    done
    systemctl daemon-reload >/dev/null 2>&1 || return 1
    for _unit in $UNITS; do
        [ -f "$SERVICE_STATE_BACKUP/$_unit.present" ] || continue
        if [ -f "$SERVICE_STATE_BACKUP/$_unit.enabled" ]; then systemctl enable "$_unit" >/dev/null 2>&1 || return 1
        else systemctl disable "$_unit" >/dev/null 2>&1 || true; fi
        if [ -f "$SERVICE_STATE_BACKUP/$_unit.active" ]; then systemctl start "$_unit" >/dev/null 2>&1 || return 1
        else systemctl stop "$_unit" >/dev/null 2>&1 || true; fi
    done
}

restore_promotion() {
    [ -f "$PROMOTION_MARKER" ] || return 0
    _restore_rc=0
    for _r in $SCRIPTS \
              xray sing-box amnezia-box geoip.dat geosite.dat; do
        if [ -f "$PROMOTION_BACKUP/$_r.absent" ]; then rm -f "$BIN_DIR/$_r" || _restore_rc=1
        # Copy then rename: a running core cannot be overwritten in place (ETXTBSY).
        elif [ -f "$PROMOTION_BACKUP/$_r" ]; then
            { cp -p "$PROMOTION_BACKUP/$_r" "$BIN_DIR/$_r.restore" \
                && mv -f "$BIN_DIR/$_r.restore" "$BIN_DIR/$_r"; } || _restore_rc=1
        else _restore_rc=1; fi
    done
    if [ -f "$PROMOTION_BACKUP/on_boot.sh.absent" ]; then rm -f "$ONBOOT_DST" || _restore_rc=1
    elif [ -f "$PROMOTION_BACKUP/on_boot.sh" ]; then cp -p "$PROMOTION_BACKUP/on_boot.sh" "$ONBOOT_DST" || _restore_rc=1
    else _restore_rc=1; fi
    if [ "$_restore_rc" = 0 ]; then rm -f "$PROMOTION_MARKER"; fi
    return "$_restore_rc"
}

# A rollback restores the previous scripts, which may not know the kernel
# WireGuard path this version's service builds; left behind, it keeps holding
# the WireGuard port and the restored core could not start. Stop the service
# while this version's scripts are still in place (its stop hook removes the
# path) and remove whatever remains; the restored service state starts it again.
teardown_kernel_ingress() {
    [ -f "$KERNEL_INGRESS_MARKER" ] || return 0
    systemctl stop proxy-unifi.service >/dev/null 2>&1 || true
    "$BIN_DIR/proxy-unifi" _ingress-down >/dev/null 2>&1 || true
}

teardown_gw_routes() {
    [ -f "$GW_ROUTES_MARKER" ] || return 0
    "$BIN_DIR/proxy-unifi" _gw-down >/dev/null 2>&1 \
        || red "Warning: gateway route teardown reported an error during rollback. See $GW_ROUTES_MARKER.error." >&2
}

release_install_lock() {
    if [ "$(cat "$LOCK_DIR/pid" 2>/dev/null || true)" = "$$" ]; then
        rm -rf "$LOCK_DIR" 2>/dev/null || true
    fi
}

cleanup() {
    _rc="$1"
    trap - EXIT INT TERM HUP
    [ -z "$ACTIVE_PID" ] || { kill "$ACTIVE_PID" 2>/dev/null || true; wait "$ACTIVE_PID" 2>/dev/null || true; }
    _keep_workdir=0
    if [ -f "$PROMOTION_MARKER" ] || [ -f "$SERVICE_STATE_MARKER" ]; then
        teardown_kernel_ingress
        teardown_gw_routes
    fi
    if ! restore_promotion; then
        red "Automatic script rollback was incomplete; recovery backup kept at $WORKDIR"
        _keep_workdir=1
    fi
    if ! restore_service_state; then
        red "Service-state rollback was incomplete; recovery backup kept at $WORKDIR"
        _keep_workdir=1
    else
        rm -f "$SERVICE_STATE_MARKER"
    fi
    release_install_lock
    [ "$_keep_workdir" = 1 ] || rm -rf "$WORKDIR"
    exit "$_rc"
}
trap 'cleanup $?' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

have() { command -v "$1" >/dev/null 2>&1; }
if have python3; then PYTHON=python3
elif have python; then PYTHON=python
else PYTHON=""
fi

bounded_curl() {
    _url="$1"; _dest="$2"; _max="$3"
    ( ulimit -f $(((_max + 511) / 512)) 2>/dev/null || exit 1
      curl -fsSL --proto-redir =https --connect-timeout 15 --max-time 120 --retry 3 \
          --max-filesize "$_max" "$_url" -o "$_dest" ) || { rm -f "$_dest"; return 1; }
    _size="$(wc -c < "$_dest" | tr -d ' ')"
    case "$_size" in ""|*[!0-9]*) rm -f "$_dest"; return 1 ;; esac
    [ "$_size" -le "$_max" ] || { rm -f "$_dest"; return 1; }
}

# The CLI's lock, read the same way: an owner is its process id plus its
# start time, so an id reused after a reboot does not keep the lock.
PROC_DIR=/proc
install_proc_start() {   # <pid>
    [ -r "$PROC_DIR/$1/stat" ] || return 1
    awk '{ sub(/^.*\) /, ""); print $20; exit }' "$PROC_DIR/$1/stat" 2>/dev/null
}

install_lock_owner_alive() {   # <lock dir>: 0 alive, 1 gone, 2 not initialized
    _la_pid="$(cat "$1/pid" 2>/dev/null || true)"
    case "$_la_pid" in ""|*[!0-9]*) return 2 ;; esac
    kill -0 "$_la_pid" 2>/dev/null || return 1
    _la_want="$(cat "$1/start" 2>/dev/null || true)"
    [ -n "$_la_want" ] || return 0
    _la_have="$(install_proc_start "$_la_pid")" || return 0
    [ "$_la_have" = "$_la_want" ]
}

acquire_install_lock() {
    mkdir -p "$ROOT" || return 1
    _tries=0
    _uninitialized=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        _owner="$(cat "$LOCK_DIR/pid" 2>/dev/null || true)"
        install_lock_owner_alive "$LOCK_DIR" && _la=0 || _la=$?
        if [ "$_la" = 2 ]; then
            _uninitialized=$((_uninitialized + 1))
            if [ "$_uninitialized" -lt 10 ]; then
                sleep 0.2 2>/dev/null || sleep 1
                continue
            fi
        fi
        _uninitialized=0
        if [ "$_la" != 0 ]; then
            [ "$(cat "$LOCK_DIR/pid" 2>/dev/null || true)" != "$_owner" ] \
                || rm -rf "$LOCK_DIR" 2>/dev/null || true
            continue
        fi
        _tries=$((_tries + 1))
        [ "$_tries" -lt 150 ] || { echo "another proxy-unifi operation is still running" >&2; return 1; }
        sleep 0.2 2>/dev/null || sleep 1
    done
    _start="$(install_proc_start "$$")" || _start=""
    if ! { [ -z "$_start" ] || printf '%s\n' "$_start" > "$LOCK_DIR/start"; } \
        || ! printf '%s\n' "$$" > "$LOCK_DIR/pid"; then
        rm -rf "$LOCK_DIR" 2>/dev/null || true; return 1
    fi
}

preflight() {
    [ -n "$PYTHON" ] || { echo "python3 is required" >&2; return 1; }
    "$PYTHON" -c 'import sys; raise SystemExit(sys.version_info < (3, 9))' \
        || { echo "Python 3.9 or newer is required" >&2; return 1; }
    have systemctl || { echo "systemctl is required" >&2; return 1; }
    for _dep in bash find sort xargs; do
        have "$_dep" || { echo "$_dep is required for boot persistence" >&2; return 1; }
    done
    have ss || { echo "ss is required for post-start socket verification" >&2; return 1; }
    have iptables || { echo "iptables is required for fail-closed sing-box protection" >&2; return 1; }
    { have wg || have openssl; } || { echo "wg or openssl is required for WireGuard keys" >&2; return 1; }
    have curl || { echo "curl is required for installation and proxy latency tests" >&2; return 1; }
    { have useradd || have adduser; } || { echo "useradd or adduser is required" >&2; return 1; }
    _free="$(df -Pk /data 2>/dev/null | awk 'NR==2 {print $4}')"
    case "$_free" in ""|*[!0-9]*) : ;; *) [ "$_free" -ge 250000 ] || { echo "need at least 250 MB free on /data" >&2; return 1; } ;; esac

    # Pin every project file in this install run to one immutable commit so CDN
    # caching or a branch update cannot produce a mixed-version package.
    if [ -z "${PROXY_UNIFI_RAW:-}" ] && [ -n "${PROXY_UNIFI_COMMIT:-}" ]; then
        _sha="$PROXY_UNIFI_COMMIT"
        case "$_sha" in *[!0-9a-f]*) _sha="" ;; esac
        [ "${#_sha}" = 40 ] || { echo "PROXY_UNIFI_COMMIT must be a full commit id" >&2; return 1; }
    elif [ -z "${PROXY_UNIFI_RAW:-}" ]; then
        _meta="$WORKDIR/proxy-unifi-commit.json"
        bounded_curl "https://api.github.com/repos/${PROJECT_REPO}/commits/${BRANCH}" \
            "$_meta" 2097152 || return 1
        _sha="$("$PYTHON" - "$_meta" <<'PY'
import json,sys
value=json.load(open(sys.argv[1],encoding="utf-8")).get("sha","")
print(value if len(value)==40 and all(c in "0123456789abcdef" for c in value) else "")
PY
)"
        [ -n "$_sha" ] || { echo "could not resolve immutable project commit" >&2; return 1; }
    fi
    if [ -n "${_sha:-}" ]; then pin_sources "$_sha"; fi
}

# Download every project file from <commit>. GitHub's record of that commit
# lists each file's git hash: with it, a copy from the jsDelivr mirror (for
# networks that cannot reach GitHub's file host) is used only when it matches,
# and a GitHub copy is checked the same way. Without it, files come from
# GitHub only.
pin_sources() {   # <commit>
    printf '%s\n' "https://raw.githubusercontent.com/${PROJECT_REPO}/$1" > "$WORKDIR/repo-raw"
    printf '%s\n' "$1" > "$WORKDIR/repo-sha"
    bounded_curl "https://api.github.com/repos/${PROJECT_REPO}/git/trees/$1?recursive=1" \
        "$WORKDIR/repo-tree.json" 8388608 || return 0
    "$PYTHON" - "$WORKDIR/repo-tree.json" "$1" > "$WORKDIR/repo-blobs" <<'PY' || { rm -f "$WORKDIR/repo-blobs"; return 0; }
import json, re, sys
tree = json.load(open(sys.argv[1], encoding="utf-8"))
if tree.get("sha") != sys.argv[2] or tree.get("truncated"):
    raise SystemExit(1)
for entry in tree["tree"]:
    if entry.get("type") == "blob" and re.fullmatch(r"[0-9a-f]{40}", entry.get("sha", "")):
        print(entry["sha"], entry["path"])
PY
    printf '%s\n' "https://cdn.jsdelivr.net/gh/${PROJECT_REPO}@$1" > "$WORKDIR/repo-cdn"
}

# 0 when <file> is what the pinned commit holds at <path> (or nothing is pinned).
verify_blob() {   # <path> <file>
    [ -f "$WORKDIR/repo-blobs" ] || return 0
    "$PYTHON" - "$WORKDIR/repo-blobs" "$1" "$2" <<'PY'
import hashlib, sys
want = dict(line.rstrip("\n").split(" ", 1)[::-1] for line in open(sys.argv[1], encoding="utf-8"))
data = open(sys.argv[3], "rb").read()
raise SystemExit(want.get(sys.argv[2]) != hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest())
PY
}

# Resolve where we copy source files from: the clone this install.sh was run
# from (sh install.sh), else the pinned download. Piped ("curl ... | sh"), $0
# is the shell, and a src/ folder in the current directory must not be used.
SCRIPT_DIR=""
case "$0" in
    install.sh|*/install.sh)
        SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || echo "")"
        [ -f "$SCRIPT_DIR/src/proxy-unifi" ] || SCRIPT_DIR="" ;;
esac
# Per-run nonce appended to every download URL. raw.githubusercontent.com is
# served through a CDN that caches each path for minutes; a reinstall could
# otherwise pull a STALE script (this is exactly what made an emoji fix look
# like it "didn't apply"). A unique query string is a fresh cache key => fresh file.
CACHEBUST="$(date +%s 2>/dev/null || echo $$)"
SOURCE_DIR=""

prepare_source_bundle() {
    [ -z "${PROXY_UNIFI_RAW:-}" ] || return 1
    [ -s "$WORKDIR/repo-sha" ] || return 1
    _sha="$(cat "$WORKDIR/repo-sha")"
    case "$_sha" in ""|*[!0-9a-f]*) return 1 ;; esac
    [ "${#_sha}" = 40 ] || return 1
    _bundle="$WORKDIR/source.tar.gz"
    _source="$WORKDIR/source"
    if [ -d "$_source/src" ]; then SOURCE_DIR="$_source"; return 0; fi
    bounded_curl "https://codeload.github.com/${PROJECT_REPO}/tar.gz/${_sha}" \
        "$_bundle" 10485760 || return 1
    rm -rf "$_source"
    mkdir -p "$_source/src" || return 1
    "$PYTHON" - "$_bundle" "$_source/src" "$SCRIPTS on_boot.sh" <<'PY' || { rm -rf "$_source"; return 1; }
import os
import shutil
import sys
import tarfile

archive_path, outdir = sys.argv[1], sys.argv[2]
needed = set(sys.argv[3].split())
found = set()
limit = 2 * 1024 * 1024
root = os.path.realpath(outdir)
with tarfile.open(archive_path, "r:gz") as archive:
    for member in archive.getmembers():
        parts = member.name.split("/")
        if len(parts) != 3 or parts[1] != "src" or parts[2] not in needed:
            continue
        if member.issym() or member.islnk() or member.isdev() or member.isfifo() \
                or not member.isfile():
            raise SystemExit("unsafe archive member")
        if member.size < 0 or member.size > limit:
            raise SystemExit("archive member too large")
        dest = os.path.realpath(os.path.join(outdir, parts[2]))
        if dest != root and not dest.startswith(root + os.sep):
            raise SystemExit("unsafe archive path")
        if parts[2] in found:
            raise SystemExit("duplicate archive member")
        source = archive.extractfile(member)
        if source is None:
            raise SystemExit("could not extract archive member")
        with source, open(dest, "wb") as output:
            shutil.copyfileobj(source, output, 1024 * 1024)
        found.add(parts[2])
missing = sorted(needed - found)
if missing:
    raise SystemExit("archive missing: " + ", ".join(missing))
PY
    SOURCE_DIR="$_source"
}

fetch_remote() {
    _base="$1"; _src="$2"; _dst="$3"; _mode="${4:-0755}"
    bounded_curl "$_base/src/$_src?cb=$CACHEBUST" "$_dst" 2097152 || return 1
    verify_blob "src/$_src" "$_dst" || { rm -f "$_dst"; echo "src/$_src does not match the pinned commit" >&2; return 1; }
    chmod "$_mode" "$_dst"
}

fetch() {
    # fetch <relative-path> <dest> [mode]
    src="$1"; dst="$2"
    _raw="$REPO_RAW"; [ -s "$WORKDIR/repo-raw" ] && _raw="$(cat "$WORKDIR/repo-raw")"
    if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/src/$src" ]; then
        install -m "${3:-0755}" "$SCRIPT_DIR/src/$src" "$dst"
    elif [ -n "$SOURCE_DIR" ] && [ -f "$SOURCE_DIR/src/$src" ]; then
        install -m "${3:-0755}" "$SOURCE_DIR/src/$src" "$dst"
    elif [ -s "$WORKDIR/repo-cdn" ] && fetch_remote "$(cat "$WORKDIR/repo-cdn")" "$src" "$dst" "${3:-0755}"; then
        :
    elif fetch_remote "$_raw" "$src" "$dst" "${3:-0755}"; then
        :
    else
        echo "need curl or a usable source archive" >&2; return 1
    fi
}

# --------------------------------------------------------------------------
# Progress bar with a light spinner (all step output is hidden -> $LOG)
# --------------------------------------------------------------------------
STEP=0
STEPS_TOTAL=5
BACKSLASH="$(printf '\134')"
_bar() {
    _f=$(( $1 * 24 / 100 )); _b=""; _i=0
    while [ "$_i" -lt 24 ]; do
        if [ "$_i" -lt "$_f" ]; then _b="${_b}#"; else _b="${_b}."; fi
        _i=$((_i + 1))
    done
    printf '[%s] %3d%%' "$_b" "$1"
}
run_step() {
    # run_step <label> <command...>
    _label="$1"; shift
    STEP=$((STEP + 1))
    _pct=$(( STEP * 100 / STEPS_TOTAL ))
    "$@" >>"$LOG" 2>&1 &
    _pid=$!
    ACTIVE_PID="$_pid"
    _i=0
    _bar_text="$(_bar "$_pct")"
    while kill -0 "$_pid" 2>/dev/null; do
        case $((_i % 4)) in 0) _sp='|' ;; 1) _sp='/' ;; 2) _sp='-' ;; *) _sp="$BACKSLASH" ;; esac
        printf '\r  %s  %s  %-40s' "$_sp" "$_bar_text" "$_label"
        _i=$((_i + 1)); sleep 0.1 2>/dev/null || sleep 1
    done
    if wait "$_pid"; then
        ACTIVE_PID=""
        printf '\r  \033[32m\342\234\223\033[0m  %s  %-40s\n' "$_bar_text" "$_label"
    else
        ACTIVE_PID=""
        printf '\r  \033[31mx\033[0m  %s  %-40s\n' "$_bar_text" "$_label"
        red "Install step failed: $_label"
        red "--- last log lines ---"
        tail -n 15 "$LOG" >&2 2>/dev/null || true
        exit 1
    fi
}

ensure_unifi_common() {
    mkdir -p "$ONBOOT_DIR"
    # Reuse a working unifi-common unit. One that systemd could not load (e.g.
    # the unbalanced-quote ExecStart shipped by earlier proxy-unifi installers)
    # is replaced below.
    if [ "$(systemctl show -p LoadState --value udm-boot 2>/dev/null)" = loaded ]; then
        systemctl enable udm-boot >/dev/null 2>&1
        return
    fi
    # Install the audited unifi-common persistence unit directly. Its upstream
    # remote installer fetches another mutable HEAD resource internally, which
    # would defeat this installer's immutable-commit policy.
    _unit="$WORKDIR/udm-boot.service"
    cat > "$_unit" <<'EOF'
[Unit]
Description=UniFi Common
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=bash -c 'mkdir -p /data/on_boot.d && find -L /data/on_boot.d -mindepth 1 -maxdepth 1 -type f -print0 | sort -z | xargs -0 -r -n 1 -- sh -c '\''if test -x "$0"; then echo "%n: running $0"; "$0"; else case "$0" in *.sh) echo "%n: sourcing $0"; . "$0";; *) echo "%n: ignoring $0";; esac; fi'\'
RemainAfterExit=true

[Install]
WantedBy=multi-user.target
EOF
    install -m 0644 "$_unit" /etc/systemd/system/udm-boot.service || return 1
    systemctl daemon-reload || return 1
    systemctl enable udm-boot >/dev/null 2>&1
}
# D19: fetch every script into a staging dir first, then promote each into the
# live BIN_DIR with an atomic rename. An interrupted/failed download therefore
# never leaves a half-written or mixed-version live install; the existing files
# stay intact. Engine binaries keep their own staged+rename logic.
_install_files_locked() {
    mkdir -p "$BIN_DIR"
    _stage="$(mktemp -d "$WORKDIR/stage.XXXXXX")" || { echo "could not stage" >&2; return 1; }
    if [ -z "${PROXY_UNIFI_RAW:-}" ]; then
        prepare_source_bundle \
            || echo "project source archive unavailable; falling back to per-file downloads" >&2
    fi
    for f in $SCRIPTS on_boot.sh; do
        fetch "$f" "$_stage/$f" 0755 || { echo "fetch failed: $f" >&2; return 1; }
        [ -s "$_stage/$f" ] || { echo "empty file fetched: $f" >&2; return 1; }
    done
    # basic sanity: the main script must be a shell script
    head -1 "$_stage/proxy-unifi" | grep -q '^#!/bin/sh' || { echo "fetched proxy-unifi looks wrong" >&2; return 1; }
    sh -n "$_stage/proxy-unifi" && sh -n "$_stage/on_boot.sh" || return 1
    "$PYTHON" -m py_compile "$_stage"/*.py || return 1
    # Checked explicitly: this function runs inside an if, where set -e is off.
    snapshot_service_state || { echo "could not record the service state for a rollback" >&2; return 1; }
    _backup="$PROMOTION_BACKUP"; mkdir -p "$_backup" || return 1
    for f in $SCRIPTS \
             xray sing-box amnezia-box geoip.dat geosite.dat; do
        if [ -e "$BIN_DIR/$f" ]; then cp -p "$BIN_DIR/$f" "$_backup/$f" || return 1
        else : > "$_backup/$f.absent"; fi
    done
    if [ -e "$ONBOOT_DST" ]; then cp -p "$ONBOOT_DST" "$_backup/on_boot.sh" || return 1
    else : > "$_backup/on_boot.sh.absent"; fi
    : > "$PROMOTION_MARKER"
    # promote atomically
    for f in $SCRIPTS; do
        if ! mv -f "$_stage/$f" "$BIN_DIR/$f" || ! chmod 0755 "$BIN_DIR/$f"; then
            return 1
        fi
    done
    # remove the pre-rename generator name so an upgraded install isn't left with
    # a stale, unused mkconfig.py alongside mkxray.py.
    rm -f "$BIN_DIR/mkconfig.py"
    mv -f "$_stage/on_boot.sh" "$ONBOOT_DST" || return 1
    chmod 0755 "$ONBOOT_DST" || return 1
    # The 'proxy' symlink comes with the service step (boot-recover).
    # Keep the marker and backup through core update + service installation.
    # The parent clears it only after the final step succeeds; any later failure
    # therefore restores one coherent pre-install set of scripts and assets.
}

install_files() {
    acquire_install_lock || return 1
    if _install_files_locked; then _rc=0; else _rc=$?; fi
    if [ "$_rc" != 0 ] && ! restore_promotion; then
        return 1
    fi
    release_install_lock
    return "$_rc"
}

: > "$LOG" 2>/dev/null || true
printf '\n  Installing proxy-unifi\n\n'
run_step "Checking gateway prerequisites" preflight
run_step "Preparing boot persistence" ensure_unifi_common
run_step "Installing files"           install_files
run_step "Updating proxy cores"       "$BIN_DIR/proxy-unifi" _update
run_step "Installing service"         "$BIN_DIR/proxy-unifi" boot-recover
rm -f "$PROMOTION_MARKER" "$SERVICE_STATE_MARKER" || { red "Could not commit installation transaction."; exit 1; }
# What the CLI's updates compare against: the branch, and the commit or "local"
# for a copy installed from a clone or an unpinned PROXY_UNIFI_RAW.
_installed=local
[ -n "$SCRIPT_DIR" ] || _installed="$(cat "$WORKDIR/repo-sha" 2>/dev/null || echo local)"
printf '%s %s\n' "$BRANCH" "$_installed" > "$ROOT/version" || true
printf '\n'
grn "Installed."
cat <<'EOF'

Run: "proxy"

...for the management menu. Then:

1. Import your proxy server or subscription link, select nodes if needed

2. Copy shown WireGuard settings into a .conf file on your computer. Then, go to:

unifi.ui.com -> Settings -> VPN -> VPN Client -> Create New -> Type: WireGuard

...and use the saved .conf file in "Upload Configuration File"

3. Route selected traffic through the created VPN profile in Policy Engine, utilising native UniFi UI and its functionality

4. Success!

Everything, updates included, is in the "proxy" menu.

EOF
