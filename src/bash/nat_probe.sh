#!/usr/bin/env bash
# nat_probe.sh — report this host's NAT / routing configuration (local inspection).
# Module 03/04/11. Defensive: inspects the LOCAL machine (a router/firewall or a
# client) and summarizes how NAT is configured here. No traffic is sent.
#
# For *external* NAT-type (cone/symmetric) classification, use the STUN tools:
#   src/python/stun_nat_classifier.py, src/nodejs/stun_nat_type.js
#
# Usage: sudo ./nat_probe.sh            (some data needs root/nft/conntrack)
set -euo pipefail

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

bold "== Interfaces & addresses =="
if have ip; then ip -brief addr show 2>/dev/null || ip addr show; else ifconfig -a; fi

echo
bold "== Default route(s) =="
if have ip; then ip route show default; else netstat -rn | grep -i default || true; fi

echo
bold "== IP forwarding (router?) =="
for f in /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding; do
  [ -r "$f" ] && echo "  $f = $(cat "$f")"
done

echo
bold "== NAT rules =="
if have nft; then
  echo "-- nftables nat tables --"
  nft list ruleset 2>/dev/null | awk '/table (ip|ip6|inet) .*nat/{p=1} p{print} /^}/{if(p)print "";}' \
     | grep -Ei 'table .*nat|snat|dnat|masquerade|redirect|netmap|chain ' || echo "  (none or needs root)"
fi
if have iptables; then
  echo "-- iptables -t nat (legacy) --"
  (iptables -t nat -S 2>/dev/null | grep -Ev '^-P .* ACCEPT$' || true) | sed 's/^/  /'
fi

echo
bold "== Active NAT translations (conntrack) =="
if have conntrack; then
  # Show only entries that are actually being translated (src/dst rewrite).
  conntrack -L 2>/dev/null | grep -E 'src=.*dst=.*src=.*dst=' | \
    awk '{print "  "$0}' | head -20 || echo "  (none or needs root)"
  cnt=$( (conntrack -C 2>/dev/null) || echo '?')
  echo "  tracked connections: $cnt"
elif [ -r /proc/net/nf_conntrack ]; then
  head -10 /proc/net/nf_conntrack | sed 's/^/  /'
else
  echo "  conntrack not available"
fi

echo
bold "== Helpers / ALGs loaded (potential risk) =="
if have lsmod; then
  lsmod | grep -E 'nf_(nat|conntrack)_(ftp|sip|h323|tftp|pptp|irc)' | sed 's/^/  /' \
    || echo "  none loaded (good)"
fi

echo
bold "== Summary =="
fwd=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0)
if [ "$fwd" = "1" ]; then
  echo "  This host forwards packets (acts as a router/firewall)."
else
  echo "  This host does not forward (likely an endpoint/client)."
fi
if have nft && nft list ruleset 2>/dev/null | grep -qiE 'masquerade|snat'; then
  echo "  Source NAT is configured here (this box translates outbound)."
fi
echo "  For external cone/symmetric classification, run a STUN classifier."
