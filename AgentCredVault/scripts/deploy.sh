#!/usr/bin/env bash
# Deployment script for the three-process credential vault (no systemd).
#
#   cvstore  ── AF_UNIX store socket ── cvproxyd ── mgmt.sock ── cvclient
#                                        └─ transparent TLS capture (0.0.0.0:4100)
#
# Subcommands:
#   up         create directories, copy binaries, start cvstore then
#              cvproxyd (under a supervisor), export the MITM CA certificate
#              for distribution, then verify with `cvclient validate`. The CA
#              pair must already exist at CA_CERT_FILE/CA_KEY_FILE. With a
#              capture section in the bootstrap config the daemon installs the
#              netfilter rules itself and refuses startup if they cannot be
#              installed. Rules are removed on exit: the daemon removes them
#              on graceful shutdown, and the supervisor removes them after an
#              abnormal exit.
#   stop       stop cvproxyd (which removes its capture rules) then cvstore.
#   uninstall  stop the daemon, run `cvproxyd uninstall-capture` as a safety
#              net, then stop cvstore.
#   status     show processes, sockets, listeners and the capture chains.
#
# `up` is idempotent: running processes are left alone and rule installation is
# idempotent. The vault is never deleted by this script.
#
# Requires root (directories, sockets, netfilter). The vault data directory
# must be 0700 and owned by the cvstore uid.
#
# Environment (defaults follow the binaries):
#   BIN_DIR             binaries to deploy             (repo target/release)
#   PREFIX              install root                    /opt/credsvault
#   STATE_DIR           runtime dir (sockets, logs)     /run/credsvault
#   DATA_DIR            vault                           /var/lib/cvstore
#   STORE_SOCKET        cvstore socket                /run/cvstore/store.sock
#   MGMT_SOCKET         management socket               $STATE_DIR/mgmt.sock
#   CA_FILE             exported MITM CA cert (PEM)     /etc/credsvault/ca.pem
#   CA_CERT_FILE        provisioned MITM CA cert        /etc/credsvault/tls/ca.crt
#   CA_KEY_FILE         provisioned MITM CA key         /etc/credsvault/tls/ca.key
#   CONFIG_FILE         daemon bootstrap config         /etc/credsvault/cvproxyd.json
#   LISTEN_TRANSPARENT  transparent listener            (bootstrap config; default 0.0.0.0:4100)
#   CAPTURE_INTERFACE   VM/sandbox bridge; empty = do not touch netfilter
#   CAPTURE_SUBNET      bridge subnet, e.g. 192.168.56.0/24
#   CAPTURE_GATEWAY     host address on that bridge, e.g. 192.168.56.1
#
# The root password is never read by this script; run it through sudo yourself.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

BIN_DIR="${BIN_DIR:-$REPO_DIR/target/release}"
PREFIX="${PREFIX:-/opt/credsvault}"
STATE_DIR="${STATE_DIR:-/run/credsvault}"
DATA_DIR="${DATA_DIR:-/var/lib/cvstore}"
STORE_SOCKET="${STORE_SOCKET:-/run/cvstore/store.sock}"
MGMT_SOCKET="${MGMT_SOCKET:-$STATE_DIR/mgmt.sock}"
CA_FILE="${CA_FILE:-/etc/credsvault/ca.pem}"
CA_CERT_FILE="${CA_CERT_FILE:-/etc/credsvault/tls/ca.crt}"
CA_KEY_FILE="${CA_KEY_FILE:-/etc/credsvault/tls/ca.key}"
CONFIG_FILE="${CONFIG_FILE:-/etc/credsvault/cvproxyd.json}"
LISTEN_TRANSPARENT="${LISTEN_TRANSPARENT:-}"
CAPTURE_INTERFACE="${CAPTURE_INTERFACE:-}"
CAPTURE_SUBNET="${CAPTURE_SUBNET:-}"
CAPTURE_GATEWAY="${CAPTURE_GATEWAY:-}"

STORE_PID_FILE="$STATE_DIR/cvstore.pid"
DAEMON_PID_FILE="$STATE_DIR/cvproxyd.pid"
STORE_LOG="$STATE_DIR/cvstore.log"
DAEMON_LOG="$STATE_DIR/cvproxyd.log"

CTL=("$PREFIX/bin/cvclient" --mgmt-socket "$MGMT_SOCKET")

say() { printf '%s\n' "$*"; }
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

need_root() {
    [ "$(id -u)" -eq 0 ] || die "must run as root (directories, sockets, netfilter)"
}

pid_alive() { # pid-file
    [ -s "$1" ] || return 1
    local pid state
    pid=$(cat "$1")
    [ -n "$pid" ] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    # A zombie has not been reaped yet; treat it as stopped.
    state=$(awk '{print $3}' "/proc/$pid/stat" 2>/dev/null) || return 0
    [ "$state" != "Z" ]
}

wait_for() { # path, seconds
    local i
    for i in $(seq 1 $(( $2 * 10 ))); do
        [ -e "$1" ] && return 0
        sleep 0.1
    done
    return 1
}

# ------------------------------------------------------------------ directories
prepare_dirs() {
    install -d -m 0700 "$DATA_DIR"
    chmod 0700 "$DATA_DIR"
    install -d -m 0755 "$STATE_DIR" "$(dirname "$STORE_SOCKET")" "$(dirname "$MGMT_SOCKET")"
    install -d -m 0755 "$(dirname "$CA_FILE")" "$(dirname "$CONFIG_FILE")"
    install -d -m 0755 "$(dirname "$CA_CERT_FILE")"
    install -d -m 0700 "$(dirname "$CA_KEY_FILE")"
    install -d -m 0755 "$PREFIX" "$PREFIX/bin"
}

install_bins() {
    local b
    for b in cvstore cvproxyd cvclient; do
        [ -x "$BIN_DIR/$b" ] || die "$BIN_DIR/$b not found (cargo build --release)"
        if [ "$(readlink -f "$BIN_DIR/$b")" != "$(readlink -f "$PREFIX/bin/$b" 2>/dev/null || echo -)" ]; then
            install -m 0755 "$BIN_DIR/$b" "$PREFIX/bin/$b"
        fi
    done
    # The supervisor waits for cvproxyd and removes capture rules after an
    # abnormal exit.
    install -m 0755 "$SCRIPT_DIR/cvproxyd-supervisor.sh" "$PREFIX/bin/cvproxyd-supervisor"
}

# The MITM CA is provided by the deployment. `up` accepts it only when both
# files exist; it never generates key material itself. Provision the pair with
# your PKI or an offline tool (for example openssl) and keep the key at 0600.
ensure_ca() {
    local have_cert=0 have_key=0
    [ -f "$CA_CERT_FILE" ] && have_cert=1
    [ -f "$CA_KEY_FILE" ] && have_key=1
    if [ "$have_cert" -eq 1 ] && [ "$have_key" -eq 1 ]; then
        chmod 0600 "$CA_KEY_FILE"
        chmod 0644 "$CA_CERT_FILE"
        say "CA files present: $CA_CERT_FILE, $CA_KEY_FILE"
        return
    fi
    if [ "$have_cert" -ne "$have_key" ]; then
        die "only one of CA_CERT_FILE/CA_KEY_FILE exists; provision both or remove both"
    fi
    die "CA files missing: provision $CA_CERT_FILE and $CA_KEY_FILE (openssl or your PKI)"
}

# The transparent listener: an explicit LISTEN_TRANSPARENT wins; otherwise the
# value already in the bootstrap config is preserved, so re-running `up` does
# not silently move a deployed listener back to the default.
effective_listen() {
    if [ -n "$LISTEN_TRANSPARENT" ]; then
        printf '%s' "$LISTEN_TRANSPARENT"
        return
    fi
    if [ -f "$CONFIG_FILE" ]; then
        python3 - "$CONFIG_FILE" <<'PY' 2>/dev/null
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("listen_transparent", "0.0.0.0:4100"))
except Exception:
    print("0.0.0.0:4100")
PY
        return
    fi
    printf '0.0.0.0:4100'
}

# The daemon's bootstrap parameters: store and management sockets, the
# provisioned CA files, the transparent listener, and the deployment-specific
# capture inputs.
write_daemon_config() {
    local tmp esc_store esc_mgmt esc_ca_cert esc_ca_key listen esc_listen
    esc_store="${STORE_SOCKET//\\/\\\\}"; esc_store="${esc_store//\"/\\\"}"
    esc_mgmt="${MGMT_SOCKET//\\/\\\\}";   esc_mgmt="${esc_mgmt//\"/\\\"}"
    esc_ca_cert="${CA_CERT_FILE//\\/\\\\}"; esc_ca_cert="${esc_ca_cert//\"/\\\"}"
    esc_ca_key="${CA_KEY_FILE//\\/\\\\}";   esc_ca_key="${esc_ca_key//\"/\\\"}"
    listen="$(effective_listen)"
    esc_listen="${listen//\"/\\\"}"
    tmp="$CONFIG_FILE.tmp.$$"
    if [ -n "$CAPTURE_INTERFACE" ]; then
        [ -n "$CAPTURE_SUBNET" ] && [ -n "$CAPTURE_GATEWAY" ] \
            || die "CAPTURE_INTERFACE set: CAPTURE_SUBNET and CAPTURE_GATEWAY are required"
        local esc_if esc_subnet esc_gw
        esc_if="${CAPTURE_INTERFACE//\"/\\\"}"
        esc_subnet="${CAPTURE_SUBNET//\"/\\\"}"
        esc_gw="${CAPTURE_GATEWAY//\"/\\\"}"
        {
            printf '{\n  "store_socket": "%s",\n  "mgmt_socket": "%s",\n' \
                "$esc_store" "$esc_mgmt"
            printf '  "ca_cert_file": "%s",\n  "ca_key_file": "%s",\n' \
                "$esc_ca_cert" "$esc_ca_key"
            printf '  "listen_transparent": "%s",\n' "$esc_listen"
            printf '  "capture": {\n    "interface": "%s",\n    "subnet": "%s",\n    "gateway": "%s"\n  }\n}\n' \
                "$esc_if" "$esc_subnet" "$esc_gw"
        } >"$tmp"
        say "bootstrap config $CONFIG_FILE (store $STORE_SOCKET, mgmt $MGMT_SOCKET, listen $listen, capture $CAPTURE_INTERFACE $CAPTURE_SUBNET via $CAPTURE_GATEWAY)"
    else
        {
            printf '{\n  "store_socket": "%s",\n  "mgmt_socket": "%s",\n' \
                "$esc_store" "$esc_mgmt"
            printf '  "ca_cert_file": "%s",\n  "ca_key_file": "%s",\n' \
                "$esc_ca_cert" "$esc_ca_key"
            printf '  "listen_transparent": "%s"\n}\n' "$esc_listen"
        } >"$tmp"
        say "bootstrap config $CONFIG_FILE (store $STORE_SOCKET, mgmt $MGMT_SOCKET, listen $listen, netfilter untouched)"
    fi
    chmod 0644 "$tmp"
    mv -f "$tmp" "$CONFIG_FILE"
}

# --------------------------------------------------------------------- services
start_store() {
    if pid_alive "$STORE_PID_FILE"; then
        say "cvstore already running (pid $(cat "$STORE_PID_FILE"))"
        return
    fi
    rm -f "$STORE_SOCKET"
    setsid "$PREFIX/bin/cvstore" run --socket "$STORE_SOCKET" --data "$DATA_DIR" \
        >>"$STORE_LOG" 2>&1 &
    echo $! >"$STORE_PID_FILE"
    wait_for "$STORE_SOCKET" 10 || { tail -20 "$STORE_LOG" >&2; die "cvstore did not bind $STORE_SOCKET"; }
    say "cvstore started (pid $(cat "$STORE_PID_FILE"), socket $STORE_SOCKET, vault $DATA_DIR)"
}

stop_store() {
    if pid_alive "$STORE_PID_FILE"; then
        kill "$(cat "$STORE_PID_FILE")" 2>/dev/null || true
        for _ in $(seq 1 50); do
            pid_alive "$STORE_PID_FILE" || break
            sleep 0.1
        done
        say "cvstore stopped"
    fi
    rm -f "$STORE_PID_FILE" "$STORE_SOCKET"
}

start_daemon() {
    if pid_alive "$DAEMON_PID_FILE"; then
        say "cvproxyd already running (pid $(cat "$DAEMON_PID_FILE"))"
        return
    fi
    # The supervisor is the process reaper: it waits for cvproxyd and removes
    # the capture rules after any exit, including a crash.
    setsid "$PREFIX/bin/cvproxyd-supervisor" \
        "$PREFIX/bin/cvproxyd" run --config "$CONFIG_FILE" >>"$DAEMON_LOG" 2>&1 &
    echo $! >"$DAEMON_PID_FILE"
    wait_for "$MGMT_SOCKET" 20 || { tail -20 "$DAEMON_LOG" >&2; die "cvproxyd did not start"; }
    say "cvproxyd started (pid $(cat "$DAEMON_PID_FILE"), management socket $MGMT_SOCKET)"
}

stop_daemon() {
    local alive=0
    if pid_alive "$DAEMON_PID_FILE"; then
        alive=1
        kill "$(cat "$DAEMON_PID_FILE")" 2>/dev/null || true
        # The supervisor forwards SIGTERM, waits for cvproxyd's graceful
        # shutdown, then removes any remaining capture rules.
        for _ in $(seq 1 100); do
            if ! pid_alive "$DAEMON_PID_FILE"; then
                alive=0
                break
            fi
            sleep 0.1
        done
        if [ "$alive" -eq 0 ]; then
            say "cvproxyd stopped"
        else
            say "warning: cvproxyd did not stop within 10s"
        fi
    fi
    rm -f "$DAEMON_PID_FILE" "$MGMT_SOCKET"
    return "$alive"
}

restart_daemon() {
    stop_daemon || die "cvproxyd did not stop; not restarting"
    start_daemon
}

# The listener is read from the bootstrap config at startup. If the running
# daemon is bound to a different address than the config now says (a changed
# LISTEN_TRANSPARENT, or the variable was removed), restart it so it binds the
# configured address; startup re-installs the capture rules with the new port.
sync_listener() {
    local want bound
    want="$(effective_listen)"
    bound=$("${CTL[@]}" health 2>/dev/null | python3 -c '
import json, sys
print(json.load(sys.stdin).get("listen_transparent", ""))
' 2>/dev/null || true)
    [ -n "$bound" ] || return 0
    if [ "$bound" != "$want" ]; then
        say "listener changed ($bound -> $want); restarting cvproxyd"
        restart_daemon
    fi
}

# The CA is provisioned outside the daemon. Only the certificate is exported
# for distribution; the private key never leaves its restricted location.
export_ca() {
    if [ "$(readlink -f "$CA_CERT_FILE")" != "$(readlink -f "$CA_FILE")" ]; then
        install -m 0644 "$CA_CERT_FILE" "$CA_FILE"
    fi
    say "CA certificate available at $CA_FILE (distribute it to agents, never the key)"
}

# ------------------------------------------------------------------- commands
cmd_up() {
    need_root
    if [ -n "$CAPTURE_INTERFACE" ]; then
        command -v iptables >/dev/null || die "iptables is required when CAPTURE_INTERFACE is set"
    fi
    prepare_dirs
    install_bins
    ensure_ca
    start_store
    write_daemon_config
    start_daemon
    export_ca
    sync_listener
    "${CTL[@]}" validate >/dev/null || die "cvclient validate failed"
    say "validate: ok"
    cmd_status
    say ""
    say "next: create a credential, then hand its fake_cred to the agent"
    say "  ${CTL[*]} credential add --name <name> --user-id <id> --user-name <name> \\"
    say "      --allow-host <host> --value-file <file>"
    say "  agent side: put the returned fake_cred where the tool expects the secret"
    say "  guests: install $CA_FILE in the guest trust store"
}

cmd_stop() {
    need_root
    stop_daemon || die "cvproxyd did not stop; capture rules left in place"
    # The daemon/supervisor removes the rules on exit. This is a safety net
    # for rules left behind if the supervisor itself was killed.
    "$PREFIX/bin/cvproxyd" uninstall-capture \
        || say "warning: capture rules not removed (is iptables available?)"
    stop_store
    say "stopped (vault $DATA_DIR kept; capture rules removed)"
}

cmd_uninstall() {
    need_root
    stop_daemon || die "cvproxyd did not stop; not removing capture rules"
    "$PREFIX/bin/cvproxyd" uninstall-capture \
        || die "capture rules not removed (is iptables available?)"
    stop_store
    say "capture rules removed; vault $DATA_DIR and daemon state kept"
}

cmd_status() {
    local ok=0
    if pid_alive "$STORE_PID_FILE"; then
        say "cvstore   running (pid $(cat "$STORE_PID_FILE"))"
    else
        say "cvstore   stopped"; ok=1
    fi
    if pid_alive "$DAEMON_PID_FILE"; then
        say "cvproxyd  running (pid $(cat "$DAEMON_PID_FILE"))"
    else
        say "cvproxyd  stopped"; ok=1
    fi
    [ -S "$STORE_SOCKET" ] && say "store socket $STORE_SOCKET" || say "store socket missing"
    [ -S "$MGMT_SOCKET" ] && say "mgmt socket  $MGMT_SOCKET" || say "mgmt socket missing"
    if [ -f "$CA_CERT_FILE" ] && [ -f "$CA_KEY_FILE" ]; then
        say "CA cert      $CA_CERT_FILE ($(stat -c '%a' "$CA_CERT_FILE"))"
        say "CA key       $CA_KEY_FILE ($(stat -c '%a' "$CA_KEY_FILE"))"
    else
        say "CA files     missing ($CA_CERT_FILE / $CA_KEY_FILE)"
    fi
    if command -v ss >/dev/null; then
        local want port
        want="$(effective_listen)"
        port="${want##*:}"
        say "listener (config): $want"
        ss -ltn 2>/dev/null | awk 'NR==1 || $4 ~ /:'"$port"'$/' || true
    fi
    if command -v iptables >/dev/null; then
        local jumps
        jumps=$({ iptables -t nat -S; iptables -S; } 2>/dev/null | grep -c 'CREDSVAULT_' || true)
        say "capture rules: $jumps reference(s) to CREDSVAULT_PREROUTING"
    fi
    return "$ok"
}

usage() { sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; }

case "${1:-up}" in
    up) cmd_up ;;
    stop) cmd_stop ;;
    uninstall) cmd_uninstall ;;
    status) cmd_status ;;
    -h|--help|help) usage ;;
    *) die "unknown subcommand '$1' (up|stop|uninstall|status)" ;;
esac
