#!/usr/bin/env bash
# render_diagrams.sh — render Graphviz (.dot) diagrams to PNG, and Mermaid (.mmd)
# if the Mermaid CLI (mmdc) is installed. Output alongside the sources.
set -uo pipefail
cd "$(dirname "$0")/.."
n=0
if command -v dot >/dev/null 2>&1; then
  while IFS= read -r -d '' f; do
    out="${f%.dot}.png"
    dot -Tpng "$f" -o "$out" && { echo "rendered $out"; n=$((n+1)); }
  done < <(find diagrams -name '*.dot' -print0)
else
  echo "graphviz 'dot' not found — skipping .dot rendering" >&2
fi
if command -v mmdc >/dev/null 2>&1; then
  while IFS= read -r -d '' f; do
    out="${f%.mmd}.png"
    mmdc -i "$f" -o "$out" && { echo "rendered $out"; n=$((n+1)); }
  done < <(find diagrams -name '*.mmd' -print0)
else
  echo "mermaid CLI 'mmdc' not found — Mermaid in Markdown still renders on GitHub" >&2
fi
echo "rendered $n diagram(s)."
