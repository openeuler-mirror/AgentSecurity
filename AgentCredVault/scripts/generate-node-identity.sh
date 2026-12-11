#!/usr/bin/env bash
# Generate a stable ECDSA P-256 identity for the security_gateway node.
#
# The private key and certificate must survive restarts: security_gateway
# rejects a node_id that re-registers with a different certificate.
#
# Usage:
#   scripts/generate-node-identity.sh [--out-dir DIR] [--cn NAME]
#                                     [--days N] [--ca-cert FILE] [--force]
#
# Outputs in DIR (default /etc/credsvault/etcd):
#   node.key     0600  unencrypted PKCS#8 EC private key
#   node.crt     0644  self-signed node certificate
#   node-ca.pem  0644  trust anchor for the node certificate
#
# For a single node, node-ca.pem is a copy of node.crt.  For a cluster, pass
# --ca-cert with the shared cluster CA certificate; every node still gets a
# unique node.key/node.crt.

set -euo pipefail

OUT_DIR="/etc/credsvault/etcd"
CN="$(hostname -s 2>/dev/null || hostname)"
DAYS="3650"
CA_CERT=""
FORCE=0

usage() { sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; }
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
need_value() { [ "$#" -ge 2 ] || die "$1 requires a value"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --out-dir) need_value "$@"; OUT_DIR="$2"; shift 2 ;;
        --cn)      need_value "$@"; CN="$2"; shift 2 ;;
        --days)    need_value "$@"; DAYS="$2"; shift 2 ;;
        --ca-cert) need_value "$@"; CA_CERT="$2"; shift 2 ;;
        --force)   FORCE=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (use --help)" ;;
    esac
done

case "$DAYS" in
    ''|*[!0-9]*) die "--days must be a positive integer" ;;
esac
[ "$DAYS" -gt 0 ] || die "--days must be a positive integer"
[ -n "$CN" ] || die "--cn must not be empty"
command -v openssl >/dev/null 2>&1 || die "openssl is required"

KEY="$OUT_DIR/node.key"
CRT="$OUT_DIR/node.crt"
CA_OUT="$OUT_DIR/node-ca.pem"

if [ -e "$KEY" ] || [ -e "$CRT" ] || [ -e "$CA_OUT" ]; then
    if [ "$FORCE" -ne 1 ]; then
        die "node identity already exists in $OUT_DIR; refusing to overwrite (use --force to replace)"
    fi
    rm -f "$KEY" "$CRT" "$CA_OUT"
fi

mkdir -p "$OUT_DIR"
chmod 0700 "$OUT_DIR"

umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -keyout "$KEY" -out "$CRT" -days "$DAYS" \
    -subj "/CN=$CN" -sha256 \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,digitalSignature,keyAgreement,keyCertSign" \
    -addext "extendedKeyUsage=serverAuth,clientAuth" \
    -addext "subjectAltName=DNS:$CN" >/dev/null 2>&1 \
    || die "openssl failed to generate node identity"

if [ -n "$CA_CERT" ]; then
    [ -s "$CA_CERT" ] || die "cluster CA certificate is missing: $CA_CERT"
    install -m 0644 "$CA_CERT" "$CA_OUT"
else
    install -m 0644 "$CRT" "$CA_OUT"
fi

chmod 0600 "$KEY"
chmod 0644 "$CRT" "$CA_OUT"

printf 'node identity: %s\n' "$OUT_DIR"
printf '  subject: %s\n' "$(openssl x509 -in "$CRT" -noout -subject 2>/dev/null || true)"
printf '  sha256:  %s\n' "$(openssl x509 -in "$CRT" -noout -fingerprint -sha256 2>/dev/null || true)"
