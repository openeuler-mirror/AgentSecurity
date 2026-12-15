#!/usr/bin/env bash
# CredVault service supervisor.
#
# Usage:
#   credsvault-supervisor.sh up     [options]   start cvstore + cvproxyd
#   credsvault-supervisor.sh down   [options]   stop both
#   credsvault-supervisor.sh status [options]   show service state
#   credsvault-supervisor.sh run    [options]   foreground supervisor (internal)
#
# systemd mode (default when systemctl and /run/systemd/system exist, or
# CREDSVAULT_USE_SYSTEMD=yes):
#   up/down/status delegate to cvstore.service and cvproxyd.service.
#
# Local mode (CREDSVAULT_USE_SYSTEMD=no, or systemd unavailable):
#   up starts a nohup supervisor that runs cvstore and cvproxyd and restarts
#   either process after an unexpected exit.  down stops the supervisor and
#   both children.  The supervisor removes the netfilter capture rules
#   whenever cvproxyd exits, including crashes and SIGKILL.
#
# Options:
#   --bin-dir DIR        default /opt/credsvault/bin
#   --config-dir DIR     default /etc/credsvault
#   --run-dir DIR        default /run/credsvault
#   --log-dir DIR        default /var/log/credsvault
#   --data-dir DIR       default /var/lib/cvstore (SG vault lives in vault-sg/)
#   --store-socket PATH  default /run/credsvault/store.sock
#   --mgmt-socket PATH   default /run/credsvault/mgmt.sock
#   --store-config FILE  default <config-dir>/cvstore.json
#   --proxy-config FILE  default <config-dir>/cvproxyd.json
#   --python PATH        Python interpreter for trust-bootstrap.py (default python3)
#   --systemd MODE       auto|yes|no (default auto, or CREDSVAULT_USE_SYSTEMD)

set -u

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"

BIN_DIR="${CREDSVAULT_BIN_DIR:-/opt/credsvault/bin}"
CONFIG_DIR="${CREDSVAULT_CONFIG_DIR:-/etc/credsvault}"
RUN_DIR="${CREDSVAULT_RUN_DIR:-/run/credsvault}"
LOG_DIR="${CREDSVAULT_LOG_DIR:-/var/log/credsvault}"
DATA_DIR="${CREDSVAULT_DATA_DIR:-/var/lib/cvstore}"
STORE_SOCKET="${CREDSVAULT_STORE_SOCKET:-/run/credsvault/store.sock}"
MGMT_SOCKET="${CREDSVAULT_MGMT_SOCKET:-/run/credsvault/mgmt.sock}"
STORE_CONFIG="${CREDSVAULT_STORE_CONFIG:-}"
PROXY_CONFIG="${CREDSVAULT_PROXY_CONFIG:-}"
PYTHON_BIN="${CREDSVAULT_PYTHON:-python3}"
SYSTEMD_MODE="${CREDSVAULT_USE_SYSTEMD:-auto}"

SUPERVISOR_PID_FILE=""
CVSTORE_PID_FILE=""
PROXYD_PID_FILE=""
LOG_FILE=""
CVSTORE_LOG=""
PROXYD_LOG=""

CVSTORE_PID=0
PROXYD_PID=0
STOPPING=0
CLEANED=0

die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
need_value() { [ "$#" -ge 2 ] || die "$1 requires a value"; }
log() { printf '%s credsvault-supervisor: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >&2; }
usage() { sed -n '2,/^$/p' "$SELF" | sed 's/^# \{0,1\}//'; }

has_systemd() {
    command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
}

use_systemd() {
    case "$SYSTEMD_MODE" in
        yes)
            has_systemd || die "CREDSVAULT_USE_SYSTEMD=yes but systemd is not available"
            return 0
            ;;
        no)
            return 1
            ;;
        auto)
            has_systemd
            return
            ;;
        *)
            die "invalid --systemd value: $SYSTEMD_MODE (expected auto/yes/no)"
            ;;
    esac
}

parse_options() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --bin-dir)        need_value "$@"; BIN_DIR="$2"; shift 2 ;;
            --config-dir)     need_value "$@"; CONFIG_DIR="$2"; shift 2 ;;
            --run-dir)        need_value "$@"; RUN_DIR="$2"; shift 2 ;;
            --log-dir)        need_value "$@"; LOG_DIR="$2"; shift 2 ;;
            --data-dir)       need_value "$@"; DATA_DIR="$2"; shift 2 ;;
            --store-socket)   need_value "$@"; STORE_SOCKET="$2"; shift 2 ;;
            --mgmt-socket)    need_value "$@"; MGMT_SOCKET="$2"; shift 2 ;;
            --store-config)   need_value "$@"; STORE_CONFIG="$2"; shift 2 ;;
            --proxy-config)   need_value "$@"; PROXY_CONFIG="$2"; shift 2 ;;
            --python)         need_value "$@"; PYTHON_BIN="$2"; shift 2 ;;
            --systemd)        need_value "$@"; SYSTEMD_MODE="$2"; shift 2 ;;
            -h|--help)        usage; exit 0 ;;
            *) die "unknown argument: $1 (use --help)" ;;
        esac
    done

    STORE_CONFIG="${STORE_CONFIG:-${CONFIG_DIR}/cvstore.json}"
    PROXY_CONFIG="${PROXY_CONFIG:-${CONFIG_DIR}/cvproxyd.json}"
    SUPERVISOR_PID_FILE="${RUN_DIR}/supervisor.pid"
    CVSTORE_PID_FILE="${RUN_DIR}/cvstore.pid"
    PROXYD_PID_FILE="${RUN_DIR}/cvproxyd.pid"
    LOG_FILE="${LOG_DIR}/supervisor.log"
    CVSTORE_LOG="${LOG_DIR}/cvstore.log"
    PROXYD_LOG="${LOG_DIR}/cvproxyd.log"
    DEPLOY_CONFIG="${CREDSVAULT_DEPLOY_CONFIG:-${HOME:-/root}/.agentos/deploy/config.yaml}"
    TRUST_BOOTSTRAP="${CREDSVAULT_TRUST_BOOTSTRAP:-$(dirname "$SELF")/trust-bootstrap.py}"
    TRUST_BUNDLE="${CREDSVAULT_TRUST_BUNDLE:-${CONFIG_DIR}/etcd/node-ca.pem}"
    TRUST_RETRY_TIMEOUT="${CREDSVAULT_TRUST_RETRY_TIMEOUT:-300}"
}

read_pid() {
    local file="$1" pid
    [ -s "$file" ] || return 1
    pid="$(tr -cd '0-9' < "$file" 2>/dev/null)"
    [ -n "$pid" ] || return 1
    printf '%s' "$pid"
}

process_alive() {
    local pid="$1" stat
    [ -n "$pid" ] || return 1
    kill -0 "$pid" 2>/dev/null || return 1
    if command -v ps >/dev/null 2>&1; then
        stat="$(ps -o stat= -p "$pid" 2>/dev/null)" || return 1
        stat="${stat//[[:space:]]/}"
        case "$stat" in
            Z*|'') return 1 ;;
        esac
    fi
    return 0
}

alive_pid() {
    local file="$1" pid
    pid="$(read_pid "$file")" || return 1
    process_alive "$pid" || return 1
    printf '%s' "$pid"
}

wait_socket() {
    local path="$1" timeout="$2" i n
    n=$((timeout * 2))
    for ((i = 0; i < n; i++)); do
        [ "$STOPPING" -eq 1 ] && return 1
        [ -S "$path" ] && return 0
        sleep 0.5
    done
    return 1
}

sleep_backoff() {
    local n="$1" delay i
    delay=$((n * 2))
    [ "$delay" -gt 30 ] && delay=30
    for ((i = 0; i < delay * 2; i++)); do
        [ "$STOPPING" -eq 1 ] && return 0
        sleep 0.5
    done
}

stop_pidfile() {
    local file="$1" name="$2" pid i
    pid="$(read_pid "$file" 2>/dev/null)" || {
        rm -f "$file"
        return 0
    }
    if process_alive "$pid"; then
        log "stopping ${name} (pid ${pid})"
        kill -TERM "$pid" 2>/dev/null || true
        for i in $(seq 1 30); do
            process_alive "$pid" || break
            sleep 0.5
        done
        if process_alive "$pid"; then
            log "${name} did not exit on SIGTERM; sending SIGKILL"
            kill -KILL "$pid" 2>/dev/null || true
        fi
    fi
    rm -f "$file"
}

uninstall_capture() {
    if [ -x "${BIN_DIR}/cvproxyd" ]; then
        if [ -n "${PROXY_CONFIG:-}" ] && [ -r "${PROXY_CONFIG}" ]; then
            "${BIN_DIR}/cvproxyd" uninstall-capture --config "$PROXY_CONFIG" >/dev/null 2>&1 || true
        else
            "${BIN_DIR}/cvproxyd" uninstall-capture >/dev/null 2>&1 || true
        fi
    fi
}

cleanup() {
    [ "$CLEANED" -eq 1 ] && return 0
    CLEANED=1
    stop_pidfile "$PROXYD_PID_FILE" cvproxyd
    uninstall_capture
    stop_pidfile "$CVSTORE_PID_FILE" cvstore
    # cvstore binds without unlinking; drop sockets left by a SIGKILL.
    rm -f "$STORE_SOCKET" "$MGMT_SOCKET"
    rm -f "$SUPERVISOR_PID_FILE"
}

trust_bootstrap_before_store() {
    [ -x "$TRUST_BOOTSTRAP" ] \
        || die "trust bootstrap script not executable: ${TRUST_BOOTSTRAP}"
    command -v "$PYTHON_BIN" >/dev/null 2>&1 \
        || die "Python interpreter not found: ${PYTHON_BIN}"
    log "bootstrapping node identity trust bundle"
    "$PYTHON_BIN" "$TRUST_BOOTSTRAP" \
        --config "$DEPLOY_CONFIG" \
        --cvstore-config "$STORE_CONFIG" \
        --cvstore-bin "${BIN_DIR}/cvstore" \
        --bundle "$TRUST_BUNDLE" \
        --retry-timeout "$TRUST_RETRY_TIMEOUT" \
        || die "trust bootstrap failed; refusing to start cvstore"
}

start_store() {
    trust_bootstrap_before_store
    log "starting cvstore"
    # A SIGKILLed cvstore leaves the socket behind and bind(2) would fail.
    rm -f "$STORE_SOCKET"
    "${BIN_DIR}/cvstore" run --socket "$STORE_SOCKET" --config "$STORE_CONFIG" \
        >>"$CVSTORE_LOG" 2>&1 &
    CVSTORE_PID=$!
    printf '%s\n' "$CVSTORE_PID" >"$CVSTORE_PID_FILE"
}

start_proxy() {
    log "starting cvproxyd"
    "${BIN_DIR}/cvproxyd" run --config "$PROXY_CONFIG" \
        >>"$PROXYD_LOG" 2>&1 &
    PROXYD_PID=$!
    printf '%s\n' "$PROXYD_PID" >"$PROXYD_PID_FILE"
}

prepare_dirs() {
    install -d -m 0750 "$RUN_DIR" "$(dirname "$STORE_SOCKET")" \
        || die "cannot create runtime directories (${RUN_DIR})"
    install -d -m 0700 "$LOG_DIR" || die "cannot create log directory (${LOG_DIR})"
    install -d -m 0700 "$DATA_DIR" "$DATA_DIR/vault-sg" \
        || die "cannot create data directory (${DATA_DIR})"
    : >>"$LOG_FILE" || die "cannot create log file (${LOG_FILE})"
    : >>"$CVSTORE_LOG" || die "cannot create log file (${CVSTORE_LOG})"
    : >>"$PROXYD_LOG" || die "cannot create log file (${PROXYD_LOG})"
    chmod 0600 "$LOG_FILE" "$CVSTORE_LOG" "$PROXYD_LOG" \
        || die "cannot set log file permissions"
}

run_supervisor() {
    local other rc proxy_restarts=0 store_restarts=0 proxy_started store_started now uptime

    [ -x "${BIN_DIR}/cvstore" ] || die "cvstore not executable: ${BIN_DIR}/cvstore"
    [ -x "${BIN_DIR}/cvproxyd" ] || die "cvproxyd not executable: ${BIN_DIR}/cvproxyd"
    [ -r "$STORE_CONFIG" ] || die "cvstore config not readable: ${STORE_CONFIG}"
    [ -r "$PROXY_CONFIG" ] || die "cvproxyd config not readable: ${PROXY_CONFIG}"

    prepare_dirs

    if other="$(alive_pid "$SUPERVISOR_PID_FILE")" && [ "$other" != "$$" ]; then
        die "supervisor already running (pid ${other})"
    fi
    printf '%s\n' "$$" >"$SUPERVISOR_PID_FILE"

    trap 'STOPPING=1' TERM INT
    trap cleanup EXIT

    start_store
    if ! wait_socket "$STORE_SOCKET" 30; then
        log "cvstore did not create ${STORE_SOCKET}; see ${CVSTORE_LOG}"
        exit 1
    fi
    start_proxy
    if ! wait_socket "$MGMT_SOCKET" 15; then
        log "cvproxyd did not create ${MGMT_SOCKET}; see ${PROXYD_LOG}"
        exit 1
    fi
    log "services ready"

    proxy_started="$(date +%s)"
    store_started="$(date +%s)"

    while [ "$STOPPING" -eq 0 ]; do
        if ! process_alive "$CVSTORE_PID"; then
            wait "$CVSTORE_PID" 2>/dev/null
            rc=$?
            log "cvstore exited (rc=${rc})"
            [ "$STOPPING" -eq 0 ] || break
            now="$(date +%s)"
            uptime=$((now - store_started))
            [ "$uptime" -ge 60 ] && store_restarts=0
            store_restarts=$((store_restarts + 1))
            if [ "$store_restarts" -gt 5 ]; then
                log "cvstore restarted too many times; giving up"
                exit 1
            fi
            # cvproxyd holds a connection to the old store, so restart both.
            stop_pidfile "$PROXYD_PID_FILE" cvproxyd
            uninstall_capture
            sleep_backoff "$store_restarts"
            [ "$STOPPING" -eq 0 ] || break
            start_store
            store_started="$(date +%s)"
            if ! wait_socket "$STORE_SOCKET" 30; then
                log "cvstore did not recreate ${STORE_SOCKET}; see ${CVSTORE_LOG}"
                exit 1
            fi
            start_proxy
            proxy_started="$(date +%s)"
            if ! wait_socket "$MGMT_SOCKET" 15; then
                log "cvproxyd did not recreate ${MGMT_SOCKET}; see ${PROXYD_LOG}"
                exit 1
            fi
        elif ! process_alive "$PROXYD_PID"; then
            wait "$PROXYD_PID" 2>/dev/null
            rc=$?
            log "cvproxyd exited (rc=${rc})"
            [ "$STOPPING" -eq 0 ] || break
            uninstall_capture
            now="$(date +%s)"
            uptime=$((now - proxy_started))
            [ "$uptime" -ge 60 ] && proxy_restarts=0
            proxy_restarts=$((proxy_restarts + 1))
            if [ "$proxy_restarts" -gt 5 ]; then
                log "cvproxyd restarted too many times; giving up"
                exit 1
            fi
            sleep_backoff "$proxy_restarts"
            [ "$STOPPING" -eq 0 ] || break
            start_proxy
            proxy_started="$(date +%s)"
            if ! wait_socket "$MGMT_SOCKET" 15; then
                log "cvproxyd did not recreate ${MGMT_SOCKET}; see ${PROXYD_LOG}"
                exit 1
            fi
        else
            sleep 0.5
        fi
    done

    log "supervisor stopping"
}

up_local() {
    local supervisor i

    if supervisor="$(alive_pid "$SUPERVISOR_PID_FILE")"; then
        log "already running (supervisor pid ${supervisor})"
        return 0
    fi
    # A SIGKILLed supervisor leaves its children behind. Stop them before
    # starting a new supervisor, otherwise the new cvstore cannot bind.
    stop_pidfile "$PROXYD_PID_FILE" cvproxyd
    uninstall_capture
    stop_pidfile "$CVSTORE_PID_FILE" cvstore
    rm -f "$STORE_SOCKET" "$MGMT_SOCKET"
    rm -f "$SUPERVISOR_PID_FILE"
    prepare_dirs

    export CREDSVAULT_BIN_DIR="$BIN_DIR"
    export CREDSVAULT_CONFIG_DIR="$CONFIG_DIR"
    export CREDSVAULT_RUN_DIR="$RUN_DIR"
    export CREDSVAULT_LOG_DIR="$LOG_DIR"
    export CREDSVAULT_DATA_DIR="$DATA_DIR"
    export CREDSVAULT_STORE_SOCKET="$STORE_SOCKET"
    export CREDSVAULT_MGMT_SOCKET="$MGMT_SOCKET"
    export CREDSVAULT_STORE_CONFIG="$STORE_CONFIG"
    export CREDSVAULT_PROXY_CONFIG="$PROXY_CONFIG"
    export CREDSVAULT_PYTHON="$PYTHON_BIN"
    export CREDSVAULT_USE_SYSTEMD="no"

    nohup "$SELF" run >>"$LOG_FILE" 2>&1 &
    supervisor=$!

    if ! wait_socket "$STORE_SOCKET" 30; then
        log "cvstore did not start; see ${CVSTORE_LOG}"
        process_alive "$supervisor" && kill -TERM "$supervisor" 2>/dev/null || true
        return 1
    fi
    if ! wait_socket "$MGMT_SOCKET" 15; then
        log "cvproxyd did not start; see ${PROXYD_LOG}"
        process_alive "$supervisor" && kill -TERM "$supervisor" 2>/dev/null || true
        return 1
    fi

    log "services started (supervisor pid ${supervisor})"
}

down_local() {
    local supervisor i

    if supervisor="$(alive_pid "$SUPERVISOR_PID_FILE")"; then
        log "stopping supervisor (pid ${supervisor})"
        kill -TERM "$supervisor" 2>/dev/null || true
        for i in $(seq 1 40); do
            process_alive "$supervisor" || break
            sleep 0.5
        done
        if process_alive "$supervisor"; then
            log "supervisor did not exit on SIGTERM; sending SIGKILL"
            kill -KILL "$supervisor" 2>/dev/null || true
        fi
    fi
    rm -f "$SUPERVISOR_PID_FILE"

    # Fallback when the supervisor was killed without running its cleanup.
    stop_pidfile "$PROXYD_PID_FILE" cvproxyd
    uninstall_capture
    stop_pidfile "$CVSTORE_PID_FILE" cvstore
    rm -f "$STORE_SOCKET" "$MGMT_SOCKET"
    log "services stopped"
}

status_local() {
    local rc=0 pid name file path

    for entry in "supervisor:${SUPERVISOR_PID_FILE}" \
                 "cvstore:${CVSTORE_PID_FILE}" \
                 "cvproxyd:${PROXYD_PID_FILE}"; do
        name="${entry%%:*}"
        file="${entry#*:}"
        if pid="$(alive_pid "$file")"; then
            printf '%s: running (pid %s)\n' "$name" "$pid"
        elif [ -e "$file" ]; then
            printf '%s: failed (stale pid file)\n' "$name"
            rc=1
        else
            printf '%s: stopped\n' "$name"
        fi
    done

    for entry in "store.sock:${STORE_SOCKET}" "mgmt.sock:${MGMT_SOCKET}"; do
        name="${entry%%:*}"
        path="${entry#*:}"
        if [ -S "$path" ]; then
            printf '%s: present (%s)\n' "$name" "$path"
        else
            printf '%s: absent (%s)\n' "$name" "$path"
        fi
    done
    return "$rc"
}

systemd_up() {
    [ -f /etc/systemd/system/cvstore.service ] \
        || die "cvstore.service is not installed (run the package install first)"
    [ -f /etc/systemd/system/cvproxyd.service ] \
        || die "cvproxyd.service is not installed (run the package install first)"

    systemctl start cvstore.service || die "failed to start cvstore.service"
    wait_socket "$STORE_SOCKET" 30 \
        || die "cvstore did not create ${STORE_SOCKET} (systemctl status cvstore.service)"
    systemctl start cvproxyd.service || die "failed to start cvproxyd.service"
    wait_socket "$MGMT_SOCKET" 15 \
        || die "cvproxyd did not create ${MGMT_SOCKET} (systemctl status cvproxyd.service)"
    log "services started (systemd)"
}

systemd_down() {
    systemctl stop cvproxyd.service 2>/dev/null || true
    systemctl stop cvstore.service 2>/dev/null || true
    log "services stopped (systemd)"
}

systemd_status() {
    local rc=0 svc
    for svc in cvstore cvproxyd; do
        if systemctl is-active --quiet "${svc}.service" 2>/dev/null; then
            printf '%s: running\n' "$svc"
        elif systemctl is-failed --quiet "${svc}.service" 2>/dev/null; then
            printf '%s: failed\n' "$svc"
            rc=1
        else
            printf '%s: stopped\n' "$svc"
        fi
    done
    return "$rc"
}

main() {
    [ "$#" -ge 1 ] || { usage; exit 2; }
    local cmd="$1"
    shift
    parse_options "$@"

    case "$cmd" in
        up)
            if use_systemd; then systemd_up; else up_local; fi
            ;;
        down)
            if use_systemd; then systemd_down; else down_local; fi
            ;;
        status)
            if use_systemd; then systemd_status; else status_local; fi
            ;;
        run)
            if use_systemd; then
                die "systemd is available; use 'up' or set CREDSVAULT_USE_SYSTEMD=no"
            fi
            run_supervisor
            ;;
        -h|--help|help)
            usage
            ;;
        *)
            die "unknown command: $cmd (use --help)"
            ;;
    esac
}

main "$@"
