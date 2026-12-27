#!/usr/bin/env bash
# run_tests.sh — smoke tests for the multi-language SDK and tools.
# Runs each language's unit tests (if its toolchain is present), then a STUN
# cross-language interop check. Safe to run offline; sends no external traffic.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
PASS=0; FAIL=0; SKIP=0
SB="${TMPDIR:-/tmp}/fwkit-tests.$$"
mkdir -p "$SB"
trap 'rm -rf "$SB"; pkill -f "stun_server" 2>/dev/null; true' EXIT

pass(){ printf "  \033[32mPASS\033[0m %s\n" "$1"; PASS=$((PASS+1)); }
fail(){ printf "  \033[31mFAIL\033[0m %s\n" "$1"; FAIL=$((FAIL+1)); }
skip(){ printf "  \033[33mSKIP\033[0m %s\n" "$1"; SKIP=$((SKIP+1)); }
have(){ command -v "$1" >/dev/null 2>&1; }

echo "== Unit tests =="
# Python fwkit
if have python3; then
  if python3 - >/dev/null 2>&1 <<'PY'
import sys; sys.path.insert(0,"src/python")
from fwkit import stun,nat,detect
r,t=stun.build_binding_request(); s=stun.build_binding_success(t,"203.0.113.7",40000)
assert stun.parse_binding_response(s,t)==("203.0.113.7",40000)
assert detect.beaconing([0,60,120,180,240]).is_beacon
assert not detect.beaconing([0,3,120,121,400]).is_beacon
assert "DROP" in detect.firewall_verdict(1,0,5)
PY
  then pass "python fwkit"; else fail "python fwkit"; fi
else skip "python (no python3)"; fi

# Go
if have go; then
  export GOFLAGS=-mod=mod GOCACHE="$SB/gocache" GOPATH="$SB/gopath"
  if (cd src/golang && go test ./pkg/... >/dev/null 2>&1); then pass "go fwkit"; else fail "go fwkit"; fi
else skip "go"; fi

# Rust
if have cargo; then
  export CARGO_HOME="$SB/cargo" CARGO_TARGET_DIR="$SB/rust-target"
  if (cd src/rust && cargo test --offline --lib >/dev/null 2>&1); then pass "rust fwkit"; else fail "rust fwkit"; fi
else skip "rust"; fi

# Node
if have node; then
  if node src/nodejs/test_fwkit.js >/dev/null 2>&1; then pass "node fwkit"; else fail "node fwkit"; fi
else skip "node"; fi

# C example (header lib)
if have cc; then
  if cc -std=c11 -O2 -Wall -Isrc/c/include -o "$SB/ex_c" src/c/examples/example_fwkit.c -lm 2>/dev/null \
     && "$SB/ex_c" | grep -q "203.0.113.7:40000"; then pass "c fwkit"; else fail "c fwkit"; fi
else skip "c"; fi

# C++ example (header lib)
if have g++; then
  if g++ -std=c++23 -O2 -Wall -Isrc/cpp23/include -o "$SB/ex_cpp" src/cpp23/examples/example_fwkit.cpp 2>/dev/null \
     && "$SB/ex_cpp" | grep -q "203.0.113.7:40000"; then pass "c++ fwkit"; else fail "c++ fwkit"; fi
else skip "c++"; fi

# Bash lib
if have awk; then
  . src/bash/lib/fwkit.sh
  [ "$(fwkit_shannon_entropy aaaa)" = "0.0000" ] && [ "$(fwkit_beaconing 0.25 0 60 120 180 | cut -d' ' -f1)" = "1" ] \
    && pass "bash fwkit" || fail "bash fwkit"
else skip "bash (no awk)"; fi

echo "== Detector smoke tests =="
if have python3; then
  printf 'qname,qtype,rcode\n' > "$SB/dns.csv"
  for i in $(seq 1 60); do printf 'aa%02dff11bb22cc33dd44ee55longrandomlabel.tunnel.evil.com,TXT,NXDOMAIN\n' "$i" >> "$SB/dns.csv"; done
  python3 src/python/dns_tunnel_detector.py "$SB/dns.csv" >/dev/null 2>&1
  [ $? -eq 1 ] && pass "dns_tunnel_detector flags tunnel" || fail "dns_tunnel_detector"
fi

echo "== STUN interop (Python server <- clients) =="
# Build the compiled STUN clients on demand so this test is self-contained.
have go   && [ ! -x src/golang/bin/stunclient ] && (cd src/golang && go build -o bin/ ./cmd/stunclient >/dev/null 2>&1) || true
RUST_CLI=""
if have cargo; then
  (cd src/rust && cargo build --release --offline --bin stun_client >/dev/null 2>&1) || true
  RUST_CLI="${CARGO_TARGET_DIR:-src/rust/target}/release/stun_client"
fi
have cc   && [ ! -x src/c/bin/stun_client ]    && make -C src/c   >/dev/null 2>&1 || true
have g++  && [ ! -x src/cpp23/bin/stun_client ] && make -C src/cpp23 >/dev/null 2>&1 || true

if have python3; then
  P=13999
  python3 src/python/stun/stun_server.py --host 127.0.0.1 --port $P >/dev/null 2>&1 &
  SRV=$!; sleep 0.6
  check(){ echo "$1" | grep -qi "reflex" && pass "$2 client interop" || fail "$2 client interop"; }
  check "$(timeout 6 python3 src/python/stun/stun_client.py --server 127.0.0.1:$P 2>&1)" python
  have node  && check "$(timeout 6 node src/nodejs/stun/stun_client.js --server 127.0.0.1:$P 2>&1)" node
  [ -x src/golang/bin/stunclient ] && check "$(timeout 6 src/golang/bin/stunclient -server 127.0.0.1:$P 2>&1)" go
  [ -n "$RUST_CLI" ] && [ -x "$RUST_CLI" ] && check "$(timeout 6 "$RUST_CLI" --server 127.0.0.1:$P 2>&1)" rust
  [ -x src/c/bin/stun_client ] && check "$(timeout 6 src/c/bin/stun_client 127.0.0.1 $P 2>&1)" c
  [ -x src/cpp23/bin/stun_client ] && check "$(timeout 6 src/cpp23/bin/stun_client 127.0.0.1 $P 2>&1)" c++
  check "$(timeout 6 src/bash/stun_client.sh 127.0.0.1 $P 2>&1)" bash
  kill $SRV 2>/dev/null; wait $SRV 2>/dev/null
else skip "stun interop (no python3)"; fi

echo "== Attack simulations (security verification) =="
# Each simulates an attack and ASSERTS the secure outcome: the attack is
# blocked by stateful inspection, or detected by the detectors, or the hardened
# config denies it. A FAIL here means the defense regressed.

# Build the flow_table stateful simulator if needed.
FT=src/cpp23/bin/flow_table
if [ ! -x "$FT" ] && have g++; then
  (cd src/cpp23 && make >/dev/null 2>&1) || true
fi

if [ -x "$FT" ]; then
  # Attack 1: FIN scan (stray FIN, no prior SYN) MUST be INVALID (dropped).
  out=$(printf 'tcp,192.0.2.66,40000,10.0.0.9,22,F\n' | "$FT")
  echo "$out" | grep -q "=> INVALID" && pass "FIN scan blocked (stateful INVALID)" || fail "FIN scan NOT blocked"
  # Attack 2: XMAS scan (FIN+PSH+URG) MUST be INVALID.
  out=$(printf 'tcp,192.0.2.66,40001,10.0.0.9,22,FPU\n' | "$FT")
  echo "$out" | grep -q "=> INVALID" && pass "XMAS scan blocked" || fail "XMAS scan NOT blocked"
  # Attack 3: NULL scan (no flags) MUST be INVALID.
  out=$(printf 'tcp,192.0.2.66,40002,10.0.0.9,22,0\n' | "$FT")
  echo "$out" | grep -q "=> INVALID" && pass "NULL scan blocked" || fail "NULL scan NOT blocked"
  # Attack 4: stray ACK scan MUST be INVALID.
  out=$(printf 'tcp,192.0.2.66,40003,10.0.0.9,22,A\n' | "$FT")
  echo "$out" | grep -q "=> INVALID" && pass "ACK scan blocked" || fail "ACK scan NOT blocked"
  # Control: a legitimate handshake MUST be allowed (no false positive).
  out=$(printf 'tcp,10.0.0.5,51000,10.0.0.9,443,S\ntcp,10.0.0.9,443,10.0.0.5,51000,SA\ntcp,10.0.0.5,51000,10.0.0.9,443,A\n' | "$FT")
  echo "$out" | grep -q "=> INVALID" && fail "legit handshake wrongly blocked (false positive)" || pass "legit handshake allowed (no false positive)"
else
  skip "stateful attack sims (no flow_table / g++)"
fi

# Attack 5: port scan MUST be detected by the bash detector.
if have awk; then
  tmp="$SB/scan.log"
  for p in $(seq 1 30); do echo "kernel: FW-DROP: SRC=192.0.2.66 DST=10.0.0.1 PROTO=TCP DPT=$p"; done > "$tmp"
  src/bash/detect_portscan.sh -t 15 "$tmp" 2>/dev/null | grep -q "192.0.2.66" \
    && pass "port scan detected" || fail "port scan NOT detected"
fi

# Attack 6: C2 beaconing MUST be detected (python fwkit).
if have python3; then
  python3 - >/dev/null 2>&1 <<'PY' && pass "C2 beaconing detected" || fail "C2 beaconing NOT detected"
import sys; sys.path.insert(0,"src/python")
from fwkit import detect
assert detect.beaconing([i*60 for i in range(12)]).is_beacon       # regular beacon -> detected
assert not detect.beaconing([0,3,120,121,400,900]).is_beacon       # human -> not flagged
PY
fi

# Attack 7: hardened config MUST enforce the secure posture (config audit).
grep -q "policy drop" configs/nftables/hardened.nft \
  && grep -q "ct state invalid drop" configs/nftables/hardened.nft \
  && grep -q "rp_filter = 1" configs/iptables/sysctl-hardening.conf \
  && pass "hardened config enforces default-deny + invalid-drop + anti-spoof" \
  || fail "hardened config missing a required control"

echo
echo "==================================================="
echo "  PASS=$PASS  FAIL=$FAIL  SKIP=$SKIP"
echo "==================================================="
[ "$FAIL" -eq 0 ]
