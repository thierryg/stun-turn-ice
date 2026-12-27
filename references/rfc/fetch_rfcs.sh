#!/usr/bin/env bash
# fetch_rfcs.sh — download the RFCs referenced by this course into this directory.
# RFC texts are freely redistributable (IETF Trust). Re-run to refresh.
set -uo pipefail
cd "$(dirname "$0")"
RFCS=(791 792 793 9293 1191 8201 8200 4443 2663 4787 5382 5508 6888 \
      6146 6147 6296 5389 8489 8445 8656 5780 6886 6887 2827 3704 \
      3261 3264 3550 3711 5766 3489)
base="https://www.rfc-editor.org/rfc"
ok=0; fail=0
for n in "${RFCS[@]}"; do
  out="rfc${n}.txt"
  if [ -s "$out" ]; then echo "have  rfc$n"; ok=$((ok+1)); continue; fi
  if curl -fsSL --max-time 30 "$base/rfc${n}.txt" -o "$out" 2>/dev/null; then
    echo "fetch rfc$n ($(wc -l < "$out") lines)"; ok=$((ok+1))
  else
    echo "FAIL  rfc$n"; rm -f "$out"; fail=$((fail+1))
  fi
done
echo "done: $ok ok, $fail failed"
