#!/usr/bin/env bash
# firewall_identify.sh — remote firewall presence/type fingerprint (unprivileged).
# Module 02/06. Uses ONLY ordinary TCP connects (/dev/tcp) and ping; no raw
# packet crafting. Classifies per-port state (open/closed/filtered) and infers
# whether a dropping firewall sits in front of the target.
#
# Authorized use only: default is loopback; pass a target you own/are permitted
# to test.
#
# Usage: ./firewall_identify.sh <target> [port1 port2 ...]
#        ./firewall_identify.sh 10.30.0.10 22 80 443 3389
set -uo pipefail

TARGET="${1:-127.0.0.1}"
shift || true
PORTS=("$@")
[ "${#PORTS[@]}" -eq 0 ] && PORTS=(22 80 443 3389 8080)
TIMEOUT="${FW_TIMEOUT:-1}"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }

bold "== Firewall fingerprint: $TARGET =="

# 1) ICMP reachability + TTL hint
ttl="?"
if ping -c1 -W1 "$TARGET" >/tmp/.fwping 2>/dev/null; then
  ttl=$(grep -oE 'ttl=[0-9]+' /tmp/.fwping | head -1 | cut -d= -f2)
  echo "  ICMP echo: reply (ttl=${ttl:-?})"
  if [ -n "${ttl:-}" ]; then
    # Guess initial TTL (64 Linux, 128 Windows, 255 net gear) and hop distance.
    for init in 64 128 255; do
      if [ "$ttl" -le "$init" ]; then hops=$((init-ttl)); guess=$init; break; fi
    done
    echo "  TTL analysis: observed=$ttl, likely initial=${guess:-?}, ~${hops:-?} hops"
  fi
else
  echo "  ICMP echo: no reply (ICMP filtered or host down)"
fi
rm -f /tmp/.fwping

# 2) Per-port state via /dev/tcp (connect scan)
declare -i n_open=0 n_closed=0 n_filtered=0
open_list=""; closed_list=""; filtered_list=""
probe() {
  local p="$1"
  # timeout + bash /dev/tcp. Success=open. Fast failure=closed(RST). Timeout=filtered.
  local start end dur
  start=$(date +%s%N)
  if timeout "$TIMEOUT" bash -c "exec 3<>/dev/tcp/$TARGET/$p" 2>/dev/null; then
    exec 3>&- 3<&- 2>/dev/null || true
    echo open
    return
  fi
  end=$(date +%s%N); dur=$(( (end-start)/1000000 ))
  # If it failed well under the timeout, it was actively refused (closed/RST).
  local tmo_ms=$(( ${TIMEOUT%.*} * 1000 ))
  [ "$tmo_ms" -eq 0 ] && tmo_ms=1000
  if [ "$dur" -lt $(( tmo_ms * 8 / 10 )) ]; then echo closed; else echo filtered; fi
}

echo "  Scanning ${#PORTS[@]} ports (timeout ${TIMEOUT}s)..."
for p in "${PORTS[@]}"; do
  st=$(probe "$p")
  case "$st" in
    open)     n_open+=1;     open_list+=" $p" ;;
    closed)   n_closed+=1;   closed_list+=" $p" ;;
    filtered) n_filtered+=1; filtered_list+=" $p" ;;
  esac
  printf "    %-6s %s\n" "$p" "$st"
done

echo
bold "== Verdict =="
echo "  open:    ${open_list:- none}"
echo "  closed:  ${closed_list:- none}"
echo "  filtered:${filtered_list:- none}"
echo
if [ "$n_filtered" -eq 0 ] && [ "$n_closed" -gt 0 ]; then
  echo "  => No dropping firewall evident: closed ports return RST."
elif [ "$n_filtered" -gt 0 ] && [ "$n_closed" -eq 0 ]; then
  echo "  => DROP-policy firewall likely: non-open ports silently dropped."
elif [ "$n_filtered" -gt 0 ] && [ "$n_closed" -gt 0 ]; then
  echo "  => Selective firewall: mix of RST (closed) and drops (filtered)."
else
  echo "  => Inconclusive; try more ports or raise FW_TIMEOUT."
fi
