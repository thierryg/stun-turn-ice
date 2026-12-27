#!/usr/bin/env bash
# collect_network_inventory.sh — snapshot the local host's network/firewall posture
# for audit (Module 16/17). Read-only. Writes a timestamped report to output/.
set -uo pipefail
cd "$(dirname "$0")/.."
TS=$(date +%Y%m%d-%H%M%S)
OUT="output/inventory-${TS}.txt"
mkdir -p output
have(){ command -v "$1" >/dev/null 2>&1; }
{
  echo "# Network inventory — $(hostname) — $TS"
  echo; echo "## Interfaces"; (have ip && ip -brief addr) || ifconfig -a
  echo; echo "## Routes"; (have ip && ip route) || netstat -rn
  echo; echo "## Listening sockets"; (have ss && ss -tulpn) || netstat -tulpn 2>/dev/null
  echo; echo "## IP forwarding"; sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding 2>/dev/null
  echo; echo "## Hardening sysctls"
  sysctl net.ipv4.conf.all.rp_filter net.ipv4.tcp_syncookies \
         net.ipv4.conf.all.accept_source_route net.ipv4.conf.all.accept_redirects \
         net.netfilter.nf_conntrack_max 2>/dev/null
  echo; echo "## nftables ruleset"; (have nft && nft list ruleset 2>/dev/null) || echo "(nft unavailable or needs root)"
  echo; echo "## iptables (legacy)"; (have iptables && iptables -S 2>/dev/null) || echo "(iptables unavailable or needs root)"
  echo; echo "## conntrack helpers loaded"; (have lsmod && lsmod | grep -E 'nf_conntrack_(ftp|sip|h323|tftp|pptp)') || echo "(none)"
  echo; echo "## conntrack count"; (have conntrack && conntrack -C 2>/dev/null) || cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo "n/a"
} | tee "$OUT"
echo
echo "Saved: $OUT"
