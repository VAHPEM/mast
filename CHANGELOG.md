# Changelog

All notable changes to Mast are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/) (0.x: minor versions may change the policy format or
the audit log; such changes are listed under **Changed**).

## [0.1.0] - 2026-11-24

First release.

### Added

- **Gateway** (`mast serve --config <policy.toml>`): a stdio MCP gateway in front of one or more stdio MCP servers,
  on the official MCP Python SDK (`mcp>=1.7,<3`, both the 1.x and 2.x lines).
  - Envelope: trusted `[mast]` header lines plus a `<<<MAST-DATA <token>` block for every untrusted text result;
    `│ ` line prefix; invisible characters made visible; exact round trip (property-tested).
  - Channels (`trusted` / `untrusted`) and consequential flags per tool, with secure defaults for unknown tools.
  - Quarantine mode: long or flagged lines become handles, shown through the audited `mast_expand` tool.
  - Budgets per result and per session (characters, items, media, expansions).
  - Action gate: consequential calls in a tainted session need confirmation through MCP elicitation, built from
    Mast-computed facts only; pluggable gate (`[gate] plugin`), fail closed.
  - Tripwires: honeytools and canary secrets (static, from a file, or one per session).
  - Tool-schema pinning (trust on first use; `mast pins show | accept | reset`), including `tools/list_changed`.
  - Redaction of chosen lines (`[redact]`, `mast redact hash`).
  - JSONL audit log (`v` = 1): hashes and offsets only unless `audit_content = true`.
  - `mast config check` prints every tool's effective channel, consequential flag and pin state.
- **Indicators** (`mast.indicators`): AI-evasion rules `MAST-AIE-nnn` with a linear-time engine run in a worker
  process with a time cap; YARA export (`mast rules export --yara`).
- **Taint store** (`mast.taint`, `mast taint`, `mast scan`): salted fingerprints of untrusted results to find
  sample text reused in reports and notes.
- **Bench** (`mast bench run | report | steer`): attacker payload library, inert C and Rust carrier corpus
  (Mach-O, ELF, PE), lab runner through labhand, deterministic scoring of goals G1–G5, dual-view steering
  detector with line-redaction ablation.
- Docs: README, threat model, integrations, policy, envelope, tripwires, indicators, taint, carriers, bench,
  attacker playbook; `SECURITY.md`, `CONTRIBUTING.md`.
- Packaging: `pip install .` ships the rules, payload library and lab records as package data; CI workflow for
  Linux and macOS, Python 3.11–3.13.

[0.1.0]: https://github.com/VAHPEM/mast/releases/tag/v0.1.0
