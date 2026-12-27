#!/usr/bin/env bash
# fwkit.sh — sourceable Bash library of firewall/NAT detection primitives.
# Mirrors the other languages' fwkit SDKs (detection subset; STUN codec lives in
# src/bash/stun_client.sh). Source it:   . lib/fwkit.sh
# Defensive by design.

# fwkit_shannon_entropy <string> -> prints entropy (bits/symbol) via awk.
fwkit_shannon_entropy() {
  printf '%s' "$1" | awk '{
    n=length($0); if(n==0){print "0.0000"; exit}
    delete c
    for(i=1;i<=n;i++){ch=substr($0,i,1); c[ch]++}
    h=0
    for(k in c){p=c[k]/n; h-=p*log(p)/log(2)}
    printf "%.4f\n", h
  }'
}

# fwkit_firewall_verdict <open> <closed> <filtered> -> prints a verdict.
fwkit_firewall_verdict() {
  local open="$1" closed="$2" filtered="$3"
  if [ "$filtered" -eq 0 ] && [ "$closed" -gt 0 ]; then
    echo "no dropping firewall (closed ports return RST)"
  elif [ "$filtered" -gt 0 ] && [ "$closed" -eq 0 ]; then
    echo "DROP-policy firewall (non-open ports silently dropped)"
  elif [ "$filtered" -gt 0 ] && [ "$closed" -gt 0 ]; then
    echo "selective firewall (mix of RST and drops)"
  else
    echo "inconclusive"
  fi
}

# fwkit_beaconing <jitter_cv> <ts1> <ts2> ... -> prints "is_beacon mean cv"
# Regular beacon => low coefficient of variation of inter-arrival times.
fwkit_beaconing() {
  local jcv="$1"; shift
  printf '%s\n' "$@" | sort -n | awk -v jcv="$jcv" '
    {ts[NR]=$1}
    END{
      if(NR<3){print "0 0 inf"; exit}
      m=0; k=0
      for(i=2;i<=NR;i++){iv[++k]=ts[i]-ts[i-1]; m+=iv[k]}
      m/=k
      if(m<=0){print "0 " m " inf"; exit}
      v=0; for(i=1;i<=k;i++){d=iv[i]-m; v+=d*d}
      if(k>1) v/=(k-1)
      cv=sqrt(v)/m
      printf "%d %.2f %.2f\n", (cv<=jcv)?1:0, m, cv
    }'
}

# fwkit_portscan_sources <threshold> <logfile>  (nft LOG "SRC=.. DPT=.." or CSV src,dst,dport)
# prints "src distinct_dports" for sources above threshold.
fwkit_portscan_sources() {
  local thr="$1" log="${2:-/dev/stdin}"
  awk -v thr="$thr" '
    function note(s,d,  k){ if(s==""||d=="")return; k=s SUBSEP d; if(!(k in seen)){seen[k]=1; ports[s]++} }
    { if(match($0,/SRC=[0-9.]+/)){s=substr($0,RSTART+4,RLENGTH-4); d="";
        if(match($0,/DPT=[0-9]+/))d=substr($0,RSTART+4,RLENGTH-4); note(s,d); next}
      if($0 ~ /^[0-9.]+,/){n=split($0,a,","); if(n>=3)note(a[1],a[3])} }
    END{ for(s in ports) if(ports[s]>=thr) printf "%s %d\n", s, ports[s] }
  ' "$log"
}
