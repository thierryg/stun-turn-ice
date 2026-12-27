# Contributing

Thank you for helping improve this course. A few rules keep it useful and safe.

## Scope & safety (non-negotiable)

This project teaches firewall/NAT internals, evasion **understanding**, and
**defense**. Contributions must keep the dual offensive/defensive framing:

- **Every offensive technique must ship with (a) a detection method and
  (b) a mitigation.** A PR that adds an attack with no defensive counterpart
  will be rejected.
- **Lab-only.** Tools must target the provided isolated lab or user-owned hosts.
  No hard-coded third-party targets, no botnet/worm/DoS tooling, no mass
  scanning of the public Internet, no malware droppers.
- **No live exploit payloads** against real products. CVE write-ups describe root
  cause, impact and remediation, with PoC kept conceptual or lab-contained.

## Style

- Prose: US technical English, present tense, second person for instructions.
- Markdown: ATX headings, fenced code blocks with a language tag, wrap ~90 cols.
- Code: each `src/<lang>` tool is self-contained, documented, and has a
  `--help`. Prefer the standard library. Add a smoke test under `tests/`.
- Diagrams: Mermaid for inline (GitHub-rendered) + a Graphviz `.dot` twin where
  a raster is useful.

## Workflow

1. Open an issue describing the change and its defensive value.
2. Keep PRs focused (one module or one tool).
3. Run `./scripts/check_dependencies.sh` and `make test` before submitting.
4. Update the relevant chapter `README.md` and the root TOC if you add a module.

## Commit messages

Conventional-commits style: `docs(06): clarify TTL-based path discovery`,
`feat(rust): add symmetric-NAT detector`, `fix(python): handle STUN XOR mapping`.
