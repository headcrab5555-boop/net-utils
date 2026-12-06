#!/usr/bin/env bash
set -euo pipefail

readonly RIPE_WHOIS='whois.ripe.net'
readonly RIPESTAT_URL='https://stat.ripe.net/data'

usage() {
    printf 'Usage: %s IPv4\nExample: %s 199.195.198.48\nRequires: whois, curl, jq.\n' "$0" "$0"
}

show_whois() {
    printf '%s\n' "$1" | awk -v color="$color" '
        /^(route6?|origin):/ && color { printf "\033[1;36m%s\033[0m\n", $0; next }
        { print }
    '
}

stat_query() {
    curl -fsS --connect-timeout 10 --max-time 30 --get \
        --data-urlencode "resource=$2" "$RIPESTAT_URL/$1/data.json" |
        jq -e 'if .status == "ok" then .data else error("RIPEstat: " + (.status // "missing status")) end'
}

if [[ ${1:-} == -h || ${1:-} == --help ]]; then
    usage
    exit 0
fi

if (( $# != 1 )); then
    usage >&2
    exit 2
fi

for dependency in whois curl jq; do
    if ! command -v "$dependency" >/dev/null 2>&1; then
        printf 'Missing command: %s\n' "$dependency" >&2
        exit 1
    fi
done

ip=$1
if ! jq -en --arg ip "$ip" '
    $ip | split(".") | length == 4 and
    all(.[]; test("^(0|[1-9][0-9]{0,2})$") and (tonumber <= 255))
' >/dev/null 2>&1; then
    printf 'Expected an IPv4 address: %s\n' "$ip" >&2
    exit 2
fi

color=0
if [[ -t 1 ]]; then
    color=1
fi

printf 'Host: %s/32\nContaining /24: %s.0/24 (not necessarily the BGP prefix)\n\n' "$ip" "${ip%.*}"
whois_output=$(whois "$ip")
show_whois "$whois_output"

# Some WHOIS clients stop at ARIN after a transfer to RIPE.
if ! [[ $whois_output =~ (^|$'\n')origin: ]] && [[ $whois_output == *"$RIPE_WHOIS"* ]]; then
    printf '\nWHOIS via %s:\n' "$RIPE_WHOIS"
    whois_output=$(whois -h "$RIPE_WHOIS" "$ip")
    show_whois "$whois_output"
fi

asns=$(printf '%s\n' "$whois_output" | awk '
    /^origin:/ && toupper($2) ~ /^AS[0-9]+$/ { print toupper($2) }
' | sort -u)

if [[ -z $asns ]]; then
    printf '\nNo WHOIS origin; looking up the origin in RIPEstat RIS data.\n'
    network_info=$(stat_query network-info "$ip")
    printf '%s\n' "$network_info" | jq -r '"RIS prefix: \(.prefix // "not found")"'
    asns=$(printf '%s\n' "$network_info" | jq -r '.asns[] | tostring | "AS" + .')
fi

if [[ -z $asns ]]; then
    printf 'No origin AS found for %s.\n' "$ip" >&2
    exit 1
fi

printf '\nAS prefixes observed by RIPEstat (default window: last 2 weeks).\n'
printf 'Announcements do not establish ownership or reachability.\n'
while IFS= read -r asn; do
    printf '\n%s:\n' "$asn"
    prefixes=$(stat_query announced-prefixes "$asn")
    printf '%s\n' "$prefixes" | jq -r '
        "Period: \(.query_starttime) — \(.query_endtime)",
        (.prefixes | map(.prefix) | unique |
            if length == 0 then "No prefixes found." else .[] end)
    '
done <<< "$asns"
