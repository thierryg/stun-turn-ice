#!/usr/bin/env bash
# check_dependencies.sh — verify the toolchain for building and running the course.
set -u
ok=0; warn=0
chk(){ # name  minver-note  required(1/0)
  if command -v "$1" >/dev/null 2>&1; then
    printf "  \033[32mOK\033[0m   %-12s %s\n" "$1" "$($1 --version 2>&1 | head -1)"
    ok=$((ok+1))
  else
    if [ "${3:-1}" = "1" ]; then
      printf "  \033[31mMISS\033[0m %-12s (required) — %s\n" "$1" "$2"
    else
      printf "  \033[33mOPT\033[0m  %-12s (optional) — %s\n" "$1" "$2"
      warn=$((warn+1))
    fi
  fi
}
echo "== Core =="
chk python3 "docs tools, detectors, PDF build" 1
chk pandoc  "PDF generation" 1
echo "== PDF engines (need one) =="
chk weasyprint "pandoc --pdf-engine=weasyprint" 0
chk xelatex    "Unicode-friendly LaTeX" 0
chk pdflatex   "LaTeX (ASCII-sanitized)" 0
echo "== Compilers =="
chk gcc  "C tools" 0
chk g++  "C++23 tools (needs -std=c++23 support)" 0
chk go   "Go tools" 0
chk cargo "Rust tools" 0
chk node "Node.js tools" 0
echo "== Diagrams =="
chk dot  "Graphviz diagram rendering" 0
chk mmdc "Mermaid CLI (optional; GitHub renders Mermaid)" 0
echo "== Lab =="
chk docker "lab containers" 0
chk tcpdump "packet capture in labs" 0
chk nft "nftables (lab firewall)" 0
chk conntrack "connection tracking inspection" 0
echo
echo "Found $ok tools; $warn optional missing."
if ! command -v weasyprint >/dev/null 2>&1 && ! command -v xelatex >/dev/null 2>&1 \
   && ! command -v pdflatex >/dev/null 2>&1; then
  echo "WARNING: no PDF engine found — install weasyprint or a LaTeX engine for PDF build." >&2
fi
