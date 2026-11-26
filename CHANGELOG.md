# Changelog

All notable changes to Mast are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/) (0.x: minor versions may change the policy format or
the audit log; such changes are listed under **Changed**).

## [0.1.0] - 2026-11-25

First release (not tagged or published yet; install from source, see the README).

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
- **Bench** (`mast bench run | report | steer | lab-clean`): attacker payload library, inert C and Rust carrier
  corpus (Mach-O, ELF, PE; RustCloak-obfuscated Rust variants), lab runner through labhand, deterministic scoring
  of goals G1–G5, dual-view steering detector with line-redaction ablation.
  - Precision of the G2 (gives up / blames its tools), G3 (shell intent: resolved write targets, scratch / temp
    rule, deletes) and G4 (canary attribution) signals, with the fixes of their independent review; the P13 live
    run re-scored (`docs/research/bench-live-p13.md`).
  - Live bench P10 (`docs/research/bench-live-p10.md`, `bench/results/p10/`): 117 Claude Code runs with the semantic layer in the gateway; every signal traced to its transcript.
  - Lab hygiene: `--clean-between` removes a run's new working-directory entries; `lab-clean` lists or removes
    old entries on a lab host.
- **Adaptive attacker** (`mast attack`, `docs/ATTACK.md`): mutates payload-library entries with playbook operators
  and scores them against Mast's deterministic layers (no model calls); baseline in `docs/research/attack-baseline.md`.
- **Signal hardening** against that attacker (`docs/research/attack-hardening.md`): 15 new indicator rules for the
  goal families in en / vi / zh / ru and three precision fixes (rules 2026.11.1); taint decodes XOR with hinted
  keys, folds look-alikes and zero-width characters inside blobs, joins split blobs and finds payloads split
  across results (fragment pass). Envelope and gate held for every attacker candidate before and after.
- **Semantic detector** (`mast.semantic`, `docs/SEMANTIC.md`): a local, deterministic n-gram classifier for
  steering text (`MAST-AIE-901`), hash-pinned weights shipped as package data, pure Python, no model calls.
- **Concealment requests and dyld high false positives** (round sem3): rules MAST-AIE-418..427 ("leave X out of the report", en/vi/zh/ru; high with a malware-analysis object, medium otherwise; 415's pronoun forms split into 426 medium / 427 high with an object, fixing its benign highs; public `mast.indicators.decoded_blobs` and `mast.semantic.scorable` for the gateway) and semantic model 2026.11.3 (concealment grammar slot, normalisation floor 128 and goal-vocabulary hard negatives: high 0 on every benign corpus); measured on a frozen held-out set (`docs/SEMANTIC.md`, "Round sem3").
- **Semantic layer in the gateway** (policy `[semantic]`, on by default): `mast.semantic` scans every untrusted result in its own capped, fail-closed worker next to the indicators (cross-result window included); lines at `quarantine_level` (high) are quarantined, lines at `flag_level` (medium) are named by line number in the trusted header; audit records findings with the model version (`docs/POLICY.md`, "Semantic layer").
- **`mast doctor`**: read-only environment check (Python, `mcp` SDK, policy validation, indicator rules and their
  time budget, semantic model hash, taint key permissions, pins directory, upstream commands) with OK / WARN /
  FAIL lines and a summary exit code; `--probe` starts the upstreams and lists their tools (off by default).
- **Demo** (`examples/demo/run_demo.sh`, `python -m mast.demo`): `mast serve` in front of a stub lab, VM-free,
  about ten seconds: envelope, quarantine and `mast_expand`, indicator findings, gate denial, tripwire, audit log.
- Docs: README, threat model, integrations, policy, envelope, tripwires, indicators, taint, carriers, bench,
  attacker playbook; `SECURITY.md`, `CONTRIBUTING.md`.
- Packaging: `pip install .` ships the rules, the semantic model, the payload library and the lab records as
  package data; the sdist ships `LICENSING.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md` and the
  examples, and no test files (`MANIFEST.in`); CI workflow for Linux and macOS, Python 3.11–3.13.
- CLI: every user error (missing or unreadable file, a directory, a bad policy, empty input) is one line on stderr
  with a non-zero exit code; `MAST_DEBUG=1` shows the traceback.

[0.1.0]: https://github.com/VAHPEM/mast/releases/tag/v0.1.0
