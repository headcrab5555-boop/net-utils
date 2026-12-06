#!/usr/bin/env bash
set -euo pipefail

# a.root-servers.net.: https://www.internic.net/domain/named.root
readonly ROOT_DNS_IP='198.41.0.4'

usage() {
    printf 'Usage: %s DOMAIN [A|AAAA]\nExamples: %s ras4eshi.ru\n          %s example.com AAAA\n' "$0" "$0" "$0"
}

if [[ ${1:-} == -h || ${1:-} == --help ]]; then
    usage
    exit 0
fi

if (( $# < 1 || $# > 2 )); then
    usage >&2
    exit 2
fi

domain=${1%.}.
record_type=${2:-A}
if [[ $record_type != A && $record_type != AAAA ]]; then
    printf 'Record type must be A or AAAA.\n' >&2
    exit 2
fi

trace_file=$(mktemp "${TMPDIR:-/tmp}/dns-trace.XXXXXX")
trap 'rm -f "$trace_file"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# -4 selects IPv4 transport to DNS servers, including when requesting AAAA.
trace_status=0
LC_ALL=C dig -4 "@$ROOT_DNS_IP" -q "$domain" -t "$record_type" +tcp +trace +comments +time=3 \
    2>&1 | tee "$trace_file" || trace_status=$?

summary_status=0
awk -v record_type="$record_type" -v root_dns_ip="$ROOT_DNS_IP" '
    /^;; ->>HEADER<<-/ {
        status = $0
        sub(/^.*status: /, "", status)
        sub(/,.*/, "", status)
        section = ""
        authoritative = 0
        ips = ""
        alias = ""
    }

    /^;; flags:/ { authoritative = ($0 ~ /[ ;]aa[ ;]/) }
    /^;; ANSWER SECTION:/ { section = "answer"; next }
    /^;; .*SECTION:/ { section = "other"; next }

    section == "answer" && $3 == "IN" && $4 == record_type {
        ips = ips (ips == "" ? "" : ", ") $5
    }

    section == "answer" && $3 == "IN" && $4 == "CNAME" { alias = $5 }

    /^;; Received .* bytes from / {
        endpoint = $6
        ip = endpoint
        sub(/#.*/, "", ip)
        name = endpoint
        sub(/^[^(]*\(/, "", name)
        sub(/\).*/, "", name)
        if (name == endpoint || name == ip) {
            name = (ip == root_dns_ip ? "a.root-servers.net." : "")
        } else if (name !~ /\.$/) {
            name = name "."
        }
        hop = ip (name == "" ? "" : " (" name ")")
        path = path (path == "" ? "" : " -> ") hop
        if (status == "NOERROR" && authoritative && ips != "") {
            final_ips = ips
        }
    }

    END {
        print "\nDelegation path (each query is sent by this computer):"
        if (path == "") {
            print "No DNS responses received."
            exit 1
        }
        if (final_ips != "") {
            print path " -> [" final_ips "]"
            exit 0
        }
        print path
        if (alias != "") {
            print "CNAME -> " alias " (run this script for that name to continue)"
        }
        print "No final " record_type " record in dig output. Last DNS status: " status
        exit 1
    }
' "$trace_file" || summary_status=$?

if (( trace_status != 0 )); then
    exit "$trace_status"
fi
exit "$summary_status"
