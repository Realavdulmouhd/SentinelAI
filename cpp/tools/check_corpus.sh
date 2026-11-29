#!/usr/bin/env bash
# Run sentinel-decode-stats over every capture in a directory. Exit status 0 or 1 from the tool
# (complete or cut-off capture) and 2 (rejected at open, e.g. unsupported link type) are expected;
# anything else is a crash or sanitizer report and fails the check.
set -euo pipefail

tool=$1
corpus=$2
read=0 rejected=0 failed=0
shopt -s nullglob
for capture in "$corpus"/*.pcap "$corpus"/*.pcapng; do
    set +e
    timeout 30 "$tool" "$capture" > /dev/null 2> stderr.txt
    rc=$?
    set -e
    case $rc in
        0 | 1) read=$((read + 1)) ;;
        2) rejected=$((rejected + 1)) ;;
        *) failed=$((failed + 1)); echo "FAILED ($rc): $capture"; head -20 stderr.txt ;;
    esac
done
rm -f stderr.txt
echo "read=$read rejected=$rejected failed=$failed"
[ "$failed" -eq 0 ] && [ "$read" -gt 0 ]
