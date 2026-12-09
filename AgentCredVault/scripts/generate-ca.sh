#!/usr/bin/env bash
# Generate a wrapped local MITM CA for cvproxyd via `cvctl ca generate`.
#
# Usage:
#   scripts/generate-ca.sh [--out DIR] [--cn NAME] [--days N]
#                          [--curve P-256|P-384] [--newkey] [--oldkey]
#
# Outputs, in DIR (default ./credsvault-ca):
#   ca.crt  0644  self-signed CA certificate
#   ca.pem  0644  copy of ca.crt for distribution to agents/guests
#   ca.key  0600  wrapped PKCS#8 private key (JSON container)
#   1.bin   0600  S1 shard
#
# S2 is written to the fixed /etc/credsvault/2.bin (0600).
# If DIR/ca.key already exists, the command re-wraps that CA under fresh
# shards instead of generating a new key (requires --oldkey). Pass --newkey
# to force a new CA key pair and certificate instead.
# The private key is generated in memory by cvctl and never written as PEM.
# Requirements: cvctl (set CVCTL_BIN to an explicit path if it is not in PATH).

set -euo pipefail

OUT="./credsvault-ca"
CN="AgentCredsVault MITM CA"
DAYS="3650"
CURVE="P-256"
OLD_KEY=0
NEW_KEY=0

usage() { sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; }
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
need_value() { [ "$#" -ge 2 ] || die "$1 requires a value"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --out)   need_value "$@"; OUT="$2"; shift 2 ;;
        --cn)    need_value "$@"; CN="$2"; shift 2 ;;
        --days)  need_value "$@"; DAYS="$2"; shift 2 ;;
        --curve) need_value "$@"; CURVE="$2"; shift 2 ;;
        --oldkey) OLD_KEY=1; shift ;;
        --newkey) NEW_KEY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (use --help)" ;;
    esac
done

if [ "$NEW_KEY" -eq 1 ] && [ "$OLD_KEY" -eq 1 ]; then
    die "--newkey and --oldkey are mutually exclusive"
fi

if [ -n "${CVCTL_BIN:-}" ]; then
    CVCTL="$CVCTL_BIN"
elif [ -x /opt/credsvault/bin/cvctl ]; then
    CVCTL=/opt/credsvault/bin/cvctl
else
    CVCTL=cvctl
fi
command -v "$CVCTL" >/dev/null 2>&1 || [ -x "$CVCTL" ] \
    || die "cvctl not found; set CVCTL_BIN to the cvctl binary"

args=(ca --out-dir "$OUT" --cn "$CN" --days "$DAYS" --curve "$CURVE")
if [ "$NEW_KEY" -eq 1 ]; then
    args+=(--newkey)
fi
if [ "$OLD_KEY" -eq 1 ]; then
    args+=(--oldkey)
fi

"$CVCTL" "${args[@]}"
