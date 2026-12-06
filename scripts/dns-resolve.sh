#!/usr/bin/env bash
set -euo pipefail

readonly GOOGLE_DNS_IP='8.8.8.8'

usage() {
    printf 'Usage: %s DOMAIN [default|google] [A|AAAA]\nExamples: %s example.com\n          %s example.com google AAAA\n' "$0" "$0" "$0"
}

if [[ ${1:-} == -h || ${1:-} == --help ]]; then
    usage
    exit 0
fi

if (( $# < 1 || $# > 3 )); then
    usage >&2
    exit 2
fi

domain=${1%.}.
mode=${2:-default}
record_type=${3:-A}
if [[ $record_type != A && $record_type != AAAA ]]; then
    printf 'Record type must be A or AAAA.\n' >&2
    exit 2
fi

case "$mode" in
    default)
        if [[ $(uname -s) == Darwin ]]; then
            # Use the first configured DNS server, including scoped resolvers.
            dns_server=$(scutil --dns | awk '/nameserver\[0\]/ && !found { print $3; found = 1 }')
            if [[ -z $dns_server ]]; then
                printf 'No DNS server found in scutil --dns.\n' >&2
                exit 1
            fi
            exec dig "@$dns_server" -q "$domain" -t "$record_type" +tcp +comments
        fi
        exec dig -q "$domain" -t "$record_type" +tcp +comments
        ;;
    google) exec dig "@$GOOGLE_DNS_IP" -q "$domain" -t "$record_type" +tcp +comments ;;
    *)
        printf 'Mode must be default or google.\n' >&2
        exit 2
        ;;
esac
