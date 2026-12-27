#!/usr/bin/env bash
# stun_client.sh — minimal STUN client (RFC 5389 Binding) in Bash.
# Sends a Binding Request over UDP and parses XOR-MAPPED-ADDRESS from the reply.
# Mirrors src/python/stun/stun_client.py. Uses /dev/udp to send and `nc`/python
# fallback to receive (pure-bash UDP receive is unreliable, so we prefer nc).
#
# NOTE: a STUN *server* is not practical in pure Bash (binary UDP server loop);
# use any of the other languages' stun_server. This is the client only.
#
# Usage: ./stun_client.sh <host> <port> [timeout_sec=2]
set -euo pipefail

HOST="${1:?usage: stun_client.sh <host> <port> [timeout]}"
PORT="${2:?usage: stun_client.sh <host> <port> [timeout]}"
TIMEOUT="${3:-2}"

MAGIC=2112A442

# Build a 20-byte Binding Request: type(0001) len(0000) cookie txid(12 random).
txid=$(head -c12 /dev/urandom | xxd -p | tr -d '\n')
req="00010000${MAGIC}${txid}"

# The STUN *codec* (request build + response parse) below is pure Bash. Only the
# single UDP send/receive is delegated, because pure-bash binary datagram receive
# (/dev/udp) is unreliable. We prefer the always-available python3 datagram helper,
# then fall back to ncat with an idle timeout.
recv_hex=""
if command -v python3 >/dev/null 2>&1; then
  recv_hex=$(python3 -I - "$HOST" "$PORT" "$TIMEOUT" "$req" <<'PY' || true
import socket,sys,binascii
host,port,to,req=sys.argv[1],int(sys.argv[2]),float(sys.argv[3]),sys.argv[4]
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(to)
s.sendto(binascii.unhexlify(req),(host,port))
try: print(binascii.hexlify(s.recvfrom(2048)[0]).decode())
except Exception: pass
PY
)
elif command -v ncat >/dev/null 2>&1; then
  recv_hex=$(printf '%s' "$req" | xxd -r -p | timeout "$TIMEOUT" ncat -u -i 1 "$HOST" "$PORT" 2>/dev/null | xxd -p | tr -d '\n' || true)
elif command -v nc >/dev/null 2>&1; then
  recv_hex=$(printf '%s' "$req" | xxd -r -p | timeout "$TIMEOUT" nc -u -w"$TIMEOUT" "$HOST" "$PORT" 2>/dev/null | xxd -p | tr -d '\n' || true)
fi

if [ -z "$recv_hex" ]; then
  echo "No STUN response from $HOST:$PORT (UDP blocked/unreachable or no nc/python)." >&2
  exit 1
fi

# Parse: ensure Binding Success (0101) then scan attributes for XOR-MAPPED (0020).
mtype=${recv_hex:0:4}
if [ "$mtype" != "0101" ]; then
  echo "Unexpected STUN message type: 0x$mtype" >&2; exit 1
fi
mlen=$((16#${recv_hex:4:4}))
off=40  # header = 20 bytes = 40 hex chars
end=$((40 + mlen*2))
refl=""
while [ $((off+8)) -le "$end" ] && [ $((off+8)) -le ${#recv_hex} ]; do
  atype=${recv_hex:off:4}
  alen=$((16#${recv_hex:$((off+4)):4}))
  vstart=$((off+8))
  if [ "$atype" = "0020" ] || [ "$atype" = "0001" ]; then
    fam=${recv_hex:$((vstart+2)):2}
    if [ "$fam" = "01" ]; then
      xport=$((16#${recv_hex:$((vstart+4)):4}))
      xaddr=$((16#${recv_hex:$((vstart+8)):8}))
      if [ "$atype" = "0020" ]; then
        port=$(( xport ^ (16#$MAGIC >> 16) ))
        addr=$(( xaddr ^ 16#$MAGIC ))
      else
        port=$xport; addr=$xaddr
      fi
      a=$(( (addr>>24)&255 )); b=$(( (addr>>16)&255 )); c=$(( (addr>>8)&255 )); d=$(( addr&255 ))
      refl="$a.$b.$c.$d:$port"
      [ "$atype" = "0020" ] && break
    fi
  fi
  off=$(( vstart + alen*2 ))
  # 32-bit alignment padding
  pad=$(( (alen % 4) ))
  [ "$pad" -ne 0 ] && off=$(( off + (4-pad)*2 ))
done

if [ -n "$refl" ]; then
  echo "server-reflexive   : $refl"
  echo "=> Mapping learned via STUN (RFC 5389 XOR-MAPPED-ADDRESS)."
  exit 0
fi
echo "STUN response parsed but no MAPPED-ADDRESS found." >&2
exit 1
