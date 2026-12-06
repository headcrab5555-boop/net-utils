#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: ./scan-ports.sh [OPTIONS] HOST

Scan TCP ports on an IPv4 host and identify services and versions.

Options:
  -p, --ports PORTS  Ports or ranges, e.g. 80,443,8000-9000 (default: 1-65535).
  -h, --help        Show this help.

Examples:
  ./scan-ports.sh 127.0.0.1
  ./scan-ports.sh -p 22,80,443,8000-9000 example.com

Requires nmap. Uses TCP connect scanning, so sudo is not needed.
EOF
}

fail() {
    printf 'Error: %s\n' "$1" >&2
    exit 2
}

ports=1-65535
target_host=''

while (( $# > 0 )); do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        -p|--ports)
            (( $# >= 2 )) || fail "$1 requires a port list"
            ports=$2
            shift 2
            ;;
        --)
            shift
            (( $# == 1 )) || fail 'expected one target host after --'
            [[ -z "$target_host" ]] || fail 'expected one target host'
            target_host=$1
            shift
            ;;
        -*)
            fail "unknown option: $1"
            ;;
        *)
            [[ -z "$target_host" ]] || fail 'expected one target host'
            target_host=$1
            shift
            ;;
    esac
done

[[ -n "$target_host" ]] || fail 'target host is required; use --help'
[[ "$target_host" != -* ]] || fail 'target host must not start with -'
[[ ! "$target_host" =~ [[:space:]] ]] || fail 'target host must not contain whitespace'
[[ "$ports" =~ ^[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*$ ]] || fail 'ports must be numbers or ranges separated by commas'

if ! command -v nmap >/dev/null 2>&1; then
    printf 'Error: nmap is not installed. Install it with your package manager (macOS: brew install nmap).\n' >&2
    exit 127
fi

exec nmap -sT -sV -Pn  -v --stats-every 10s -n --open -p "$ports" "$target_host"
