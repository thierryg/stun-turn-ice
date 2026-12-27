#!/usr/bin/env bash
# detect_portscan.sh — flag port-scanning sources from firewall drop logs.
# Module 06/10/17. Defensive: parses a log file of dropped/denied packets and
# reports source IPs that touched many distinct destination ports (horizontal/
# vertical scan) within the file.
#
# Accepts two common formats:
#   1) nftables/iptables kernel LOG lines containing SRC=... DST=... DPT=...
#   2) CSV:  src,dst,dport   (header optional)
#
# Usage: ./detect_portscan.sh [-t PORT_THRESHOLD] <logfile>
#        journalctl -k | ./detect_portscan.sh -t 15 /dev/stdin
set -euo pipefail

THRESHOLD=20
while getopts ":t:h" opt; do
  case "$opt" in
    t) THRESHOLD="$OPTARG" ;;
    h) echo "usage: $0 [-t threshold] <logfile>"; exit 0 ;;
    *) echo "usage: $0 [-t threshold] <logfile>" >&2; exit 2 ;;
  esac
done
shift $((OPTIND-1))
LOG="${1:-/dev/stdin}"

awk -v thr="$THRESHOLD" '
function note(src, dport,   key) {
  if (src == "" || dport == "") return
  key = src SUBSEP dport
  if (!(key in seen)) { seen[key]=1; ports[src]++ }
  hits[src]++
}
{
  line=$0
  if (match(line, /SRC=[0-9.]+/)) {
    src=substr(line, RSTART+4, RLENGTH-4)
    dport=""
    if (match(line, /DPT=[0-9]+/)) dport=substr(line, RSTART+4, RLENGTH-4)
    note(src, dport)
    next
  }
  # CSV fallback: src,dst,dport
  if (line ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+,/) {
    n=split(line, a, ",")
    if (n>=3) note(a[1], a[3])
    next
  }
}
END {
  printf "== Port-scan detection (threshold=%d distinct dports) ==\n", thr
  found=0
  for (s in ports) {
    if (ports[s] >= thr) {
      found++
      printf "  [SCAN] %-18s  distinct_dports=%-5d total_hits=%d\n", s, ports[s], hits[s]
    }
  }
  if (!found) print "  no scanning sources above threshold"
}
' "$LOG"
