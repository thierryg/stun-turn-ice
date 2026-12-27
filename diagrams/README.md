# Diagrams

Two formats:

- **Graphviz `.dot`** — render to PNG/SVG with `dot` (`./scripts/render_diagrams.sh`).
- **Mermaid `.mmd`** and the ```mermaid blocks inside the `docs/` chapters —
  render automatically on GitHub/GitLab/mkdocs, or with the Mermaid CLI `mmdc`.

| File | Topic |
|------|-------|
| `architecture/firewall-taxonomy.dot` | firewall types by inspection depth |
| `nat/nat-behavior.dot` | RFC 4787 mapping × filtering |
| `packet-flow/netfilter-hooks.dot` | Linux packet path & hooks |
| `packet-flow/evasion-vs-defense.dot` | evasion family → control |
| `sequence/stun-binding.mmd` | STUN Binding transaction |
| `sequence/ice-flow.mmd` | ICE connectivity flow |

Render Graphviz: `./scripts/render_diagrams.sh` (PNGs are git-ignored).
