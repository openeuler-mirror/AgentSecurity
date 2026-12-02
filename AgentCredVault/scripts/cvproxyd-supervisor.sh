#!/usr/bin/env bash
# Supervise one cvproxyd process and remove its netfilter rules when it exits.
#
#   cvproxyd-supervisor <cvproxyd-path> run --config <file>
#
# The daemon removes the capture rules on graceful shutdown. This wrapper is
# the reaper for abnormal exits (signal, crash, `process::exit`): it waits for
# the child and runs `cvproxyd uninstall-capture` afterwards. The uninstall is
# idempotent, so the normal path (where the daemon already cleaned up) is
# harmless.
#
# If the supervisor itself is SIGKILLed, no cleanup runs. Use systemd with
# ExecStopPost for that case.
set -u

if [ "$#" -lt 2 ]; then
    echo "usage: $0 <cvproxyd-path> <run args...>" >&2
    exit 2
fi

daemon=$1
shift

child=0

forward_term() {
    if [ "$child" -ne 0 ]; then
        kill -TERM "$child" 2>/dev/null || true
    fi
}
trap forward_term TERM INT

"$daemon" "$@" &
child=$!

# `wait` is interrupted by the trap above; keep waiting until the child is gone.
rc=0
while :; do
    wait "$child"
    rc=$?
    if kill -0 "$child" 2>/dev/null; then
        continue
    fi
    break
done

# Reaper cleanup. Covers crashes and paths that bypass the daemon's own
# shutdown hook. Idempotent when the daemon already removed the rules.
"$daemon" uninstall-capture >/dev/null 2>&1 || true

exit "$rc"
