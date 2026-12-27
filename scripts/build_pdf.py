#!/usr/bin/env python3
"""build_pdf.py — assemble the Markdown course into a single PDF.

Collects the chapters in reading order, concatenates them with a title page and a
table of contents, and renders a PDF via pandoc. It auto-selects a working PDF
engine (weasyprint, then xelatex, then pdflatex with a Unicode-sanitizing pass).

Mermaid code blocks are left as fenced code (readable); ASCII/box diagrams render
fine. To embed rendered Graphviz diagrams, run scripts/render_diagrams.sh first.

Usage:
    python3 scripts/build_pdf.py [--output output/firewall-masterclass.pdf]
                                 [--engine auto|weasyprint|xelatex|pdflatex]
                                 [--keep-md]   # keep the merged markdown
Requirements: pandoc, and one of: weasyprint | xelatex | pdflatex.
"""
from __future__ import annotations
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Reading order: main README, then each module (README + extra docs), references.
DOC_ORDER = [
    "README.md",
    "docs/00-introduction/README.md",
    "docs/00-introduction/ethics-and-legal.md",
    "docs/01-network-fundamentals/README.md",
    "docs/02-firewall-architectures/README.md",
    "docs/03-nat-technologies/README.md",
    "docs/03-nat-technologies/nat-vs-firewall.md",
    "docs/04-packet-processing/README.md",
    "docs/05-stateful-inspection/README.md",
    "docs/06-firewall-evasion/README.md",
    "docs/06-firewall-evasion/additional-techniques.md",
    "docs/07-nat-traversal/README.md",
    "docs/07-nat-traversal/stun-turn-ice-deep-dive.md",
    "docs/08-tunneling-and-encapsulation/README.md",
    "docs/09-deep-packet-inspection/README.md",
    "docs/10-ids-ips-detection/README.md",
    "docs/11-linux-netfilter/README.md",
    "docs/12-enterprise-firewalls/README.md",
    "docs/13-cloud-and-container-firewalls/README.md",
    "docs/14-audio-video-network-security/README.md",
    "docs/15-cve-and-vulnerability-analysis/README.md",
    "docs/16-hardening-and-defense/README.md",
    "docs/16-hardening-and-defense/checklist.md",
    "docs/17-monitoring-and-forensics/README.md",
    "docs/18-practical-labs/README.md",
    "docs/19-reference/README.md",
    "docs/19-reference/cheatsheet-nftables.md",
    "docs/19-reference/cheatsheet-detection.md",
    "references/rfc/README.md",
    "references/cve/README.md",
    "references/security-advisories/README.md",
]

TITLE_BLOCK = """---
title: "Firewall & NAT Security Masterclass"
subtitle: "Advanced Network Security — Firewalls, NAT, Evasion, Detection & Defense"
date: "{date}"
toc: true
toc-depth: 2
numbersections: true
geometry: margin=2.5cm
---

"""


def read(path: str) -> str:
    with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
        return fh.read()


def demote_headings(md: str) -> str:
    """Leave headings as-is; pandoc numbers sections. (Hook for future tuning.)"""
    return md


def strip_mermaid_note(md: str) -> str:
    """Annotate mermaid blocks so readers know they render on GitHub."""
    return md.replace("```mermaid",
                      "```\n[diagram: Mermaid source — renders on GitHub/mkdocs]\n")


def sanitize_for_latex(md: str) -> str:
    """Replace characters pdflatex cannot handle out of the box."""
    repl = {
        "⚠️": "[!]", "✅": "[x]", "❌": "[ ]", "⚠": "[!]",
        "→": "->", "←": "<-", "↔": "<->", "⇄": "<->", "⇒": "=>",
        "└": "+", "├": "+", "│": "|", "─": "-", "┌": "+", "┐": "+",
        "┘": "+", "┬": "+", "┴": "+", "┼": "+", "•": "*", "≈": "~",
        "≥": ">=", "≤": "<=", "–": "-", "—": "-", "’": "'", "“": '"', "”": '"',
    }
    for k, v in repl.items():
        md = md.replace(k, v)
    # drop any remaining non-latin1 to avoid pdflatex errors
    return md.encode("latin-1", "ignore").decode("latin-1")


def build_markdown(sanitize: bool) -> str:
    from datetime import date
    parts = [TITLE_BLOCK.format(date=date.today().isoformat())]
    for rel in DOC_ORDER:
        full = os.path.join(ROOT, rel)
        if not os.path.exists(full):
            print(f"  (skip missing {rel})", file=sys.stderr)
            continue
        md = read(rel)
        md = demote_headings(md)
        md = strip_mermaid_note(md)
        if sanitize:
            md = sanitize_for_latex(md)
        parts.append(f"\n\n<!-- SOURCE: {rel} -->\n\n")
        parts.append(md)
        parts.append("\n\n\\newpage\n\n")
    return "".join(parts)


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def pick_engine(requested: str) -> str:
    if requested != "auto":
        return requested
    for e in ("weasyprint", "xelatex", "pdflatex"):
        if have(e):
            return e
    return ""


def run_pandoc(md_path: str, out_path: str, engine: str) -> bool:
    cmd = ["pandoc", md_path, "-o", out_path, "--pdf-engine", engine,
           "--toc", "--toc-depth=2",
           "-f", "markdown+pipe_tables+yaml_metadata_block+fenced_code_blocks-raw_tex"]
    # GFM doesn't do numbersections; that's fine. Resource path for any images.
    cmd += ["--resource-path", ROOT]
    print("  $", " ".join(cmd))
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        print(res.stderr[-2000:], file=sys.stderr)
        return False
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Build the course PDF from Markdown.")
    ap.add_argument("--output", default="output/firewall-masterclass.pdf")
    ap.add_argument("--engine", default="auto",
                    choices=["auto", "weasyprint", "xelatex", "pdflatex"])
    ap.add_argument("--keep-md", action="store_true", help="keep the merged markdown")
    args = ap.parse_args(argv)

    if not have("pandoc"):
        print("error: pandoc not found. Install pandoc.", file=sys.stderr)
        return 2

    engine = pick_engine(args.engine)
    if not engine:
        print("error: no PDF engine found (weasyprint/xelatex/pdflatex).", file=sys.stderr)
        return 2
    print(f"Using PDF engine: {engine}")

    out = os.path.join(ROOT, args.output)
    os.makedirs(os.path.dirname(out), exist_ok=True)

    # Try the chosen engine; if it's a latex engine, sanitize Unicode.
    engines_to_try = [engine]
    if args.engine == "auto":
        # fall back through the list if the first fails
        engines_to_try = [e for e in ("weasyprint", "xelatex", "pdflatex") if have(e)]

    for eng in engines_to_try:
        sanitize = eng == "pdflatex"
        md = build_markdown(sanitize=sanitize)
        tmp = tempfile.NamedTemporaryFile("w", suffix=".md", delete=False,
                                          dir=os.path.join(ROOT, "output"), encoding="utf-8")
        tmp.write(md)
        tmp.close()
        print(f"Merged markdown: {len(md)} bytes ({len(DOC_ORDER)} sources)")
        ok = run_pandoc(tmp.name, out, eng)
        if args.keep_md:
            kept = out.replace(".pdf", ".merged.md")
            shutil.copy(tmp.name, kept)
            print(f"  kept merged markdown: {kept}")
        os.unlink(tmp.name)
        if ok:
            size = os.path.getsize(out)
            print(f"OK: {args.output} ({size/1024:.0f} KiB) via {eng}")
            return 0
        print(f"  engine {eng} failed, trying next...", file=sys.stderr)

    print("error: all PDF engines failed.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
