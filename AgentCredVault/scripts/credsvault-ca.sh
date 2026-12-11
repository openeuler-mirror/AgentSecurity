#!/usr/bin/env bash
# CredVault CA helper: generate the wrapped MITM CA and manage host trust.
#
# Usage:
#   scripts/credsvault-ca.sh generate [--out DIR] [--s2 DIR] [--cn NAME]
#                                     [--days N] [--curve P-256|P-384]
#                                     [--newkey | --oldkey]
#   scripts/credsvault-ca.sh install-trust [--ca-file FILE] [--name NAME]
#   scripts/credsvault-ca.sh remove-trust [--name NAME]
#
# generate:
#   Outputs in DIR (default ./credsvault-ca):
#     ca.crt  0644  self-signed CA certificate
#     ca.pem  0644  copy of ca.crt for distribution to agents/guests
#     ca.key  0600  wrapped PKCS#8 private key (JSON container)
#     1.bin   0600  S1 shard
#   S2 is written as DIR/2.bin (0600), where DIR is --s2 (default
#   /var/lib/credsvault).  If DIR/ca.key already exists, the command re-wraps
#   that CA under fresh shards (requires --oldkey) instead of generating a new
#   key.  Pass --newkey to force a new CA key pair and certificate instead.
#   The private key is generated in memory by cvctl and never written as PEM.
#   Requirements: cvctl (set CVCTL_BIN to an explicit path if it is not in PATH).
#
# install-trust / remove-trust:
#   Debian/Ubuntu: /usr/local/share/ca-certificates + update-ca-certificates
#   RHEL/openEuler: /etc/pki/ca-trust/source/anchors + update-ca-trust
#   The private key is never copied into the trust store.  install-trust is
#   idempotent: an already-trusted certificate with the same fingerprint is a
#   no-op.

# shellcheck shell=bash

die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
need_value() { [ "$#" -ge 2 ] || die "$1 requires a value"; }
usage() { sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; }

cert_fingerprint() {
    openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null \
        | sed 's/^.*=//' | tr -d ':' | tr 'A-F' 'a-f'
}

ca_generate() {
    local out="./credsvault-ca"
    local s2_dir=""
    local cn="AgentCredsVault MITM CA"
    local days="3650"
    local curve="P-256"
    local old_key=0
    local new_key=0

    while [ $# -gt 0 ]; do
        case "$1" in
            --out)    need_value "$@"; out="$2"; shift 2 ;;
            --s2)     need_value "$@"; s2_dir="$2"; shift 2 ;;
            --cn)     need_value "$@"; cn="$2"; shift 2 ;;
            --days)   need_value "$@"; days="$2"; shift 2 ;;
            --curve)  need_value "$@"; curve="$2"; shift 2 ;;
            --oldkey) old_key=1; shift ;;
            --newkey) new_key=1; shift ;;
            -h|--help) usage; return 0 ;;
            *) die "generate: unknown argument: $1 (use --help)" ;;
        esac
    done

    if [ "$new_key" -eq 1 ] && [ "$old_key" -eq 1 ]; then
        die "--newkey and --oldkey are mutually exclusive"
    fi

    local cvctl
    if [ -n "${CVCTL_BIN:-}" ]; then
        cvctl="$CVCTL_BIN"
    elif [ -x /opt/credsvault/current/bin/cvctl ]; then
        cvctl=/opt/credsvault/current/bin/cvctl
    elif [ -x /opt/credsvault/bin/cvctl ]; then
        cvctl=/opt/credsvault/bin/cvctl
    else
        cvctl=cvctl
    fi
    command -v "$cvctl" >/dev/null 2>&1 || [ -x "$cvctl" ] \
        || die "cvctl not found; set CVCTL_BIN to the cvctl binary"

    local args=(ca --out-dir "$out" --cn "$cn" --days "$days" --curve "$curve")
    if [ -n "$s2_dir" ]; then
        args+=(--s2 "$s2_dir")
    fi
    if [ "$new_key" -eq 1 ]; then
        args+=(--newkey)
    fi
    if [ "$old_key" -eq 1 ]; then
        args+=(--oldkey)
    fi

    "$cvctl" "${args[@]}"
}

ca_install_trust() {
    local ca_file="/etc/credsvault/tls/ca.crt"
    local name="credsvault-ca"

    while [ $# -gt 0 ]; do
        case "$1" in
            --ca-file) need_value "$@"; ca_file="$2"; shift 2 ;;
            --name)    need_value "$@"; name="$2"; shift 2 ;;
            -h|--help) usage; return 0 ;;
            *) die "install-trust: unknown argument: $1 (use --help)" ;;
        esac
    done

    [ -s "$ca_file" ] || die "CA certificate is missing: $ca_file"
    command -v openssl >/dev/null 2>&1 || die "openssl is required"

    local fp
    fp="$(cert_fingerprint "$ca_file")"
    [ -n "$fp" ] || die "cannot read CA certificate: $ca_file"

    local target
    if [ -d /usr/local/share/ca-certificates ] \
        && command -v update-ca-certificates >/dev/null 2>&1; then
        target="/usr/local/share/ca-certificates/${name}.crt"
        if [ -s "$target" ] && [ "$(cert_fingerprint "$target")" = "$fp" ]; then
            printf 'CA already trusted: %s\n' "$target"
            return 0
        fi
        install -m 0644 "$ca_file" "$target"
        update-ca-certificates >/dev/null
        printf 'CA installed: %s\n' "$target"
        return 0
    fi

    if [ -d /etc/pki/ca-trust/source/anchors ] \
        && command -v update-ca-trust >/dev/null 2>&1; then
        target="/etc/pki/ca-trust/source/anchors/${name}.crt"
        if [ -s "$target" ] && [ "$(cert_fingerprint "$target")" = "$fp" ]; then
            printf 'CA already trusted: %s\n' "$target"
            return 0
        fi
        install -m 0644 "$ca_file" "$target"
        update-ca-trust extract
        printf 'CA installed: %s\n' "$target"
        return 0
    fi

    die "no supported system trust store found (need update-ca-certificates or update-ca-trust)"
}

ca_remove_trust() {
    local name="credsvault-ca"

    while [ $# -gt 0 ]; do
        case "$1" in
            --name)    need_value "$@"; name="$2"; shift 2 ;;
            -h|--help) usage; return 0 ;;
            *) die "remove-trust: unknown argument: $1 (use --help)" ;;
        esac
    done

    local removed=0
    if [ -e "/usr/local/share/ca-certificates/${name}.crt" ]; then
        rm -f "/usr/local/share/ca-certificates/${name}.crt"
        removed=1
        if command -v update-ca-certificates >/dev/null 2>&1; then
            update-ca-certificates --fresh >/dev/null
        fi
    fi

    if [ -e "/etc/pki/ca-trust/source/anchors/${name}.crt" ]; then
        rm -f "/etc/pki/ca-trust/source/anchors/${name}.crt"
        removed=1
        if command -v update-ca-trust >/dev/null 2>&1; then
            update-ca-trust extract
        fi
    fi

    if [ "$removed" -eq 1 ]; then
        printf 'CA removed: %s\n' "$name"
    else
        printf 'CA not installed: %s\n' "$name"
    fi
}

main() {
    [ "$#" -ge 1 ] || { usage; return 2; }
    local cmd="$1"
    shift
    case "$cmd" in
        generate)                ca_generate "$@" ;;
        install-trust|install)   ca_install_trust "$@" ;;
        remove-trust|remove)     ca_remove_trust "$@" ;;
        -h|--help|help)          usage ;;
        *) die "unknown command: $cmd (use --help)" ;;
    esac
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    set -euo pipefail
    main "$@"
fi
