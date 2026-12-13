#!/usr/bin/env bash
# Build the RPM source tarball consumed by src-AgentSecurity.
#
# Usage:
#   scripts/build-source-package.sh [--output DIR] [--release N]
#
# The version comes from the repository's VERSION file.  The tarball root is
# credsvault-<version>/ and contains the Rust source, .cargo/config.toml
# (Huawei Cargo mirror), scripts, config and VERSION.  When --release is given,
# the tarball file name is credsvault-<version>-<release>.tar.gz, matching the
# RPM subpackage Release; the internal root stays credsvault-<version>/.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUTPUT_DIR="${REPO_ROOT}/dist"
RELEASE=""

usage() { sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; }
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
need_value() { [ "$#" -ge 2 ] || die "$1 requires a value"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --output) need_value "$@"; OUTPUT_DIR="$2"; shift 2 ;;
        --release) need_value "$@"; RELEASE="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1 (use --help)" ;;
    esac
done

VERSION_FILE="$REPO_ROOT/VERSION"
[ -s "$VERSION_FILE" ] || die "VERSION file is missing or empty: $VERSION_FILE"
VERSION="$(tr -d '[:space:]' < "$VERSION_FILE")"
[ -n "$VERSION" ] || die "VERSION file is empty: $VERSION_FILE"
case "$VERSION" in
    */*|*..*) die "invalid VERSION: $VERSION" ;;
esac
if [ -n "$RELEASE" ]; then
    case "$RELEASE" in
        *[!0-9]*) die "invalid release: $RELEASE (expected digits)" ;;
    esac
fi

CARGO_VERSION="$(sed -nE 's/^version[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' "$REPO_ROOT/Cargo.toml" 2>/dev/null | head -n1)"
[ -n "$CARGO_VERSION" ] || die "cannot read workspace version from Cargo.toml"
[ "$CARGO_VERSION" = "$VERSION" ] || \
    die "VERSION=$VERSION does not match Cargo.toml workspace version=$CARGO_VERSION"

for required in Cargo.toml Cargo.lock .cargo/config.toml crates scripts config; do
    [ -e "$REPO_ROOT/$required" ] || die "missing source input: $required"
done

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/credsvault-src.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
ROOT="$STAGE/credsvault-${VERSION}"
mkdir -p "$ROOT"

cp -a \
    "$REPO_ROOT/Cargo.toml" \
    "$REPO_ROOT/Cargo.lock" \
    "$REPO_ROOT/VERSION" \
    "$REPO_ROOT/.cargo" \
    "$REPO_ROOT/crates" \
    "$REPO_ROOT/scripts" \
    "$REPO_ROOT/config" \
    "$ROOT/"

# Documentation is useful in the source RPM but must not carry build output.
for doc in README.md LICENSE; do
    [ -e "$REPO_ROOT/$doc" ] && cp -a "$REPO_ROOT/$doc" "$ROOT/"
done
if [ -d "$REPO_ROOT/docs" ]; then
    cp -a "$REPO_ROOT/docs" "$ROOT/"
fi

find "$ROOT" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$ROOT" -type d -name .pytest_cache -prune -exec rm -rf {} +
find "$ROOT" -type f -name '*.pyc' -delete
rm -rf "$ROOT/target" "$ROOT/dist"

mkdir -p "$OUTPUT_DIR"
PACKAGE_NAME="credsvault-${VERSION}"
if [ -n "$RELEASE" ]; then
    PACKAGE_NAME="${PACKAGE_NAME}-${RELEASE}"
fi
TARBALL="$OUTPUT_DIR/${PACKAGE_NAME}.tar.gz"
tar --atime-preserve -czf "$TARBALL" -C "$STAGE" "credsvault-${VERSION}"
printf 'created: %s\n' "$TARBALL"
