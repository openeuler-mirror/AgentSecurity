#!/usr/bin/env bash
# Generate a local MITM CA for cvproxyd.
#
# Usage:
#   scripts/generate-ca.sh [--out DIR] [--cn NAME] [--days N]
#                          [--curve P-256|P-384] [--force]
#
# Outputs, in DIR (default ./credsvault-ca):
#   ca.key  0600  PKCS#8 private key (no passphrase)
#   ca.crt  0644  self-signed CA certificate
#   ca.pem  0644  copy of ca.crt for distribution to agents/guests
#
# Requirements: OpenSSL 1.1.1+ (for -addext).
# The private key is sensitive: keep DIR 0700, never commit it, and install
# the pair into /etc/credsvault/tls with the key mode 0600 and owner root.

set -euo pipefail

# -- configuration ----------------------------------------------------------

OUT="./credsvault-ca"
CN="AgentCredsVault MITM CA"
DAYS="3650"
CURVE="P-256"
FORCE=0

# Derived by validate_args / prepare_out_dir.
HASH=""
KEY=""
CRT=""
PEM=""
KEY_TMP=""
CRT_TMP=""
PEM_TMP=""
PUB_CERT=""
PUB_KEY=""

# -- logging ----------------------------------------------------------------

usage() { sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; }
say() { printf '%s\n' "$*"; }
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# -- argument parsing -------------------------------------------------------

need_value() { [ "$#" -ge 2 ] || die "$1 requires a value"; }

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --out)   need_value "$@"; OUT="$2"; shift 2 ;;
            --cn)    need_value "$@"; CN="$2"; shift 2 ;;
            --days)  need_value "$@"; DAYS="$2"; shift 2 ;;
            --curve) need_value "$@"; CURVE="$2"; shift 2 ;;
            --force) FORCE=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "unknown argument: $1 (use --help)" ;;
        esac
    done
}

# -- validation -------------------------------------------------------------

require_openssl() {
    command -v openssl >/dev/null 2>&1 || die "openssl not found"
    openssl version | grep -Eq '^OpenSSL (1\.1\.1|[3-9]\.)' \
        || die "OpenSSL 1.1.1+ is required for -addext"
}

validate_cn() {
    [ -n "$CN" ] || die "--cn must not be empty"
    printf '%s' "$CN" \
        | grep -Eq '^[A-Za-z0-9._-][A-Za-z0-9._ -]*[A-Za-z0-9._-]$' \
        || die "--cn must be at least two characters from [A-Za-z0-9._ -] and not start/end with a space"
}

validate_args() {
    [ -n "$OUT" ] || die "--out must not be empty"
    [ "$OUT" != "/" ] || die "--out must not be /"
    validate_cn
    [[ "$DAYS" =~ ^[1-9][0-9]*$ ]] || die "--days must be a positive integer"
    case "$CURVE" in
        P-256) HASH=sha256 ;;
        P-384) HASH=sha384 ;;
        *) die "--curve must be P-256 or P-384" ;;
    esac
    require_openssl
}

# -- output directory -------------------------------------------------------

refuse_system_dir() {
    local resolved
    resolved="$(readlink -f -- "$OUT" 2>/dev/null || true)"
    case "$resolved" in
        /|/tmp|/var|/var/tmp|/etc|/usr|/home|/root)
            die "refusing system directory: $OUT" ;;
    esac
}

ensure_owned_dir() {
    [ -e "$OUT" ] || return 0
    [ -d "$OUT" ] || die "$OUT is not a directory"
    [ ! -L "$OUT" ] || die "$OUT is a symlink; use a real directory"
    [ "$(stat -c %u -- "$OUT")" = "$(id -u)" ] \
        || die "$OUT is not owned by uid $(id -u)"
}

set_output_paths() {
    KEY="$OUT/ca.key"
    CRT="$OUT/ca.crt"
    PEM="$OUT/ca.pem"
    KEY_TMP="$OUT/.ca.key.$$"
    CRT_TMP="$OUT/.ca.crt.$$"
    PEM_TMP="$OUT/.ca.pem.$$"
    PUB_CERT="$OUT/.ca.pub.$$"
    PUB_KEY="$OUT/.key.pub.$$"
}

refuse_existing_outputs() {
    [ "$FORCE" -eq 1 ] && return 0
    local f
    for f in "$KEY" "$CRT" "$PEM"; do
        [ ! -e "$f" ] || die "$f exists; pass --force to replace it"
    done
}

prepare_out_dir() {
    refuse_system_dir
    ensure_owned_dir
    umask 077
    mkdir -p -- "$OUT"
    chmod 0700 -- "$OUT"
    set_output_paths
    refuse_existing_outputs
    trap cleanup EXIT
}

# -- generation -------------------------------------------------------------

cleanup() {
    local f
    for f in "$KEY_TMP" "$CRT_TMP" "$PEM_TMP" "$PUB_CERT" "$PUB_KEY"; do
        [ -n "$f" ] && rm -f -- "$f"
    done
}

generate_key() {
    openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$CURVE" \
        -out "$KEY_TMP"
}

generate_cert() {
    openssl req -x509 -new -key "$KEY_TMP" "-$HASH" -days "$DAYS" \
        -out "$CRT_TMP" \
        -subj "/CN=$CN" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign,digitalSignature" \
        -addext "subjectKeyIdentifier=hash"
    cp -- "$CRT_TMP" "$PEM_TMP"
    chmod 0600 -- "$KEY_TMP"
    chmod 0644 -- "$CRT_TMP" "$PEM_TMP"
}

# -- verification -----------------------------------------------------------

verify_ca() {
    openssl pkey -in "$KEY_TMP" -check -noout >/dev/null 2>&1 \
        || die "generated private key is invalid"
    openssl x509 -in "$CRT_TMP" -noout >/dev/null 2>&1 \
        || die "generated certificate is invalid"
    head -1 "$KEY_TMP" | grep -q 'BEGIN PRIVATE KEY' \
        || die "generated key is not an unencrypted PKCS#8 PEM"

    openssl x509 -in "$CRT_TMP" -noout -pubkey > "$PUB_CERT"
    openssl pkey -in "$KEY_TMP" -pubout > "$PUB_KEY"
    cmp -s "$PUB_CERT" "$PUB_KEY" \
        || die "certificate and private key do not match"

    openssl x509 -in "$CRT_TMP" -noout -text | grep -q 'CA:TRUE' \
        || die "certificate is not a CA"
    openssl x509 -in "$CRT_TMP" -noout -text | grep -q 'Certificate Sign' \
        || die "certificate cannot sign certificates"
}

# -- install and report -----------------------------------------------------

install_ca() {
    mv -f -- "$KEY_TMP" "$KEY"
    mv -f -- "$CRT_TMP" "$CRT"
    mv -f -- "$PEM_TMP" "$PEM"
    chmod 0600 -- "$KEY"
    chmod 0644 -- "$CRT" "$PEM"
}

print_summary() {
    say "CA generated in $OUT"
    say "  subject: $(openssl x509 -in "$CRT" -noout -subject | sed 's/^subject=//')"
    say "  sha256:  $(openssl x509 -in "$CRT" -noout -fingerprint -sha256 | cut -d= -f2)"
    say ""
    ls -l -- "$KEY" "$CRT" "$PEM"
    say ""
    say "Install (as root):"
    say "  install -d -m 0700 /etc/credsvault/tls"
    say "  install -o root -g root -m 0644 $CRT /etc/credsvault/tls/ca.crt"
    say "  install -o root -g root -m 0600 $KEY /etc/credsvault/tls/ca.key"
    say "  install -o root -g root -m 0644 $PEM /etc/credsvault/ca.pem"
    say ""
    say "Then set in /etc/credsvault/cvproxyd.json:"
    say '  "ca_cert_file": "/etc/credsvault/tls/ca.crt",'
    say '  "ca_key_file":  "/etc/credsvault/tls/ca.key"'
    say ""
    say "Distribute ca.pem to agents/guests, restart cvproxyd, then delete $OUT:"
    say "  rm -rf -- $OUT"
}

# -- main -------------------------------------------------------------------

main() {
    parse_args "$@"
    validate_args
    prepare_out_dir
    generate_key
    generate_cert
    verify_ca
    install_ca
    print_summary
}

main "$@"
