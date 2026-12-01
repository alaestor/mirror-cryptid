---
status: superseded by ADR-0042
---

# Plugins package their schema and executable together

A credential plugin is a Nix package with `cryptid-plugin-<name>` on `PATH` and `share/cryptid/<name>/plugin.nix`. Core and plugins exchange JSON over standard input and output. `describe` declares a single supported contract version, while plugins retain ownership of their algorithms, recipes, and response vocabulary. This keeps the extension boundary language-neutral without making core reproduce plugin semantics.
