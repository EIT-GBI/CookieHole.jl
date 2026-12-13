#!/usr/bin/env bash
# Install the nsm binary from https://github.com/JBlaschke/nsm_rs/releases.
# Never modifies PATH or any shell rc file.
set -euo pipefail

BASE_URL="https://github.com/JBlaschke/nsm_rs/releases/download"

usage() {
    cat <<'EOF'
Usage: install-nsm.sh [--version V] [--dir D] [--libc LIBC] [-h|--help]

Install the nsm binary from https://github.com/JBlaschke/nsm_rs/releases.

Options:
  --version V   release version, e.g. 0.1.1 (tag v0.1.1); default: dev
  --dir D       install directory; default: $HOME/.local/bin
  --libc LIBC   Linux only: musl, gnu or glibc2.17; default: musl
  -h, --help    print this help and exit

The script never changes PATH or any shell rc file.
EOF
}

die() {
    echo "install-nsm: $*" >&2
    exit 1
}

usage_error() {
    echo "install-nsm: $*" >&2
    echo "Run 'install-nsm.sh --help' for usage." >&2
    exit 2
}

sha256_of() {
    local file="$1"
    local line=""

    if command -v sha256sum >/dev/null 2>&1; then
        line="$(sha256sum "$file")"
    else
        line="$(shasum -a 256 "$file")"
    fi
    echo "${line%% *}"
}

version="dev"
dir="$HOME/.local/bin"
libc="musl"
libc_given=""

while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ -n "${2:-}" ] || usage_error "--version needs a value"
            version="$2"
            shift 2
            ;;
        --dir)
            [ -n "${2:-}" ] || usage_error "--dir needs a value"
            dir="$2"
            shift 2
            ;;
        --libc)
            [ -n "${2:-}" ] || usage_error "--libc needs a value"
            libc="$2"
            libc_given=1
            shift 2
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage_error "unknown option: $1"
            ;;
    esac
done

case "$libc" in
    musl | gnu | glibc2.17) ;;
    *) usage_error "invalid --libc: $libc (use musl, gnu or glibc2.17)" ;;
esac

version="${version#v}"
case "$version" in
    "" | -* | *[!A-Za-z0-9._-]*)
        usage_error "invalid version: '$version'"
        ;;
esac

ver="$version"
tag="v$version"
if [ "$ver" = "dev" ]; then
    tag="dev"
fi

os="$(uname -s)"
machine="$(uname -m)"
case "$machine" in
    arm64 | aarch64) arch="aarch64" ;;
    x86_64 | amd64)  arch="x86_64" ;;
    *)               die "unsupported architecture: $machine" ;;
esac

case "$os" in
    Darwin)
        if [ -n "$libc_given" ]; then
            die "--libc applies to Linux only"
        fi
        target="$arch-apple-darwin"
        ;;
    Linux)
        case "$libc" in
            musl)      target="$arch-unknown-linux-musl" ;;
            gnu)       target="$arch-unknown-linux-gnu" ;;
            glibc2.17) target="$arch-unknown-linux-gnu-glibc2.17" ;;
        esac
        ;;
    *) die "unsupported OS: $os" ;;
esac

name="nsm-$ver-$target"
asset="$name.tar.gz"
url="$BASE_URL/$tag/$asset"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "downloading $url"
if ! curl -fsSL -o "$tmp/$asset" "$url"; then
    die "download failed: $url"
fi
if ! curl -fsSL -o "$tmp/$asset.sha256" "$url.sha256"; then
    die "download failed: $url.sha256"
fi

expected="$(head -n 1 "$tmp/$asset.sha256")"
expected="${expected%% *}"
if [ -z "$expected" ]; then
    die "checksum file is empty: $asset.sha256"
fi

actual="$(sha256_of "$tmp/$asset")"
if [ "$actual" != "$expected" ]; then
    die "sha256 mismatch for $asset: expected $expected, got $actual"
fi

mkdir "$tmp/unpack"
tar -xzf "$tmp/$asset" -C "$tmp/unpack"
src="$tmp/unpack/$name/nsm"
if [ ! -f "$src" ]; then
    die "archive does not contain $name/nsm"
fi

mkdir -p "$dir" || die "cannot create directory: $dir"
install -m 755 "$src" "$dir/nsm"

echo "installed: $dir/nsm"
"$dir/nsm" --version

case ":$PATH:" in
    *":$dir:"*) ;;
    *) echo "hint: add $dir to PATH to run nsm by name" ;;
esac
