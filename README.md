# Mast

**A deterministic MCP gateway that keeps prompt injection planted in hostile samples from
steering AI analysts.**

AI agents now triage malware and reverse-engineer binaries through MCP tool servers (labhand,
GhidraMCP, ida-pro-mcp, rust-deobf). Samples fight back: Skynet (2025) carried instructions
for AI analysers, and the DPRK "Gaslight" backdoor (2026) embeds fake AI-framework system messages
claiming token, memory and disk failures so the agent gives up. Detection alone falls to adaptive
attacks, so Mast's guarantees are structural, with $0 cost and no model calls:

- **Envelope.** Every text result of an untrusted tool is wrapped in trusted `[mast]` header lines
  and a `<<<MAST-DATA <random token>` ... `MAST-DATA <token>>>>` block. Every content line starts
  with `│ `, and controls, bidi, zero-width, tag and other invisible characters are made visible.
  No input can forge a boundary, a header or a status, and the escaping round-trips exactly
  (property-tested). Status, truncation and sizes live only in the header, so "token limit
  reached" written inside a sample reads as sample content.
- **Channels.** Every tool is `trusted` or `untrusted`; unknown tools are untrusted.
- **Quarantine.** Long or high-risk lines become handles (`⟦H3 ...⟧`), shown only through
  `mast_expand`, which is audited and capped.
- **Budgets.** Per-session and per-result caps against token-burning samples.
- **Gate.** Once the session has seen untrusted content, a consequential tool (VM power,
  uploads, jobs) needs human confirmation through MCP elicitation, built only from facts Mast
  computed. The gate is pluggable.
- **Tripwires.** Decoy tools an honest agent never calls and canary secrets that must never
  appear in tool arguments: a trip denies the call, marks the session compromised and denies
  every later consequential call.
- **Pinning.** Tool definitions are pinned on first sight; a changed or new tool (rug pull,
  also mid-session via `tools/list_changed`) is hidden until `mast pins accept`.
- **Taint store.** Every untrusted result is fingerprinted (salted hashes); `mast scan` finds
  sample text quoted into a report or notes.
- **Audit.** A JSONL log of hashes and offsets, never raw sample text unless you opt in.

## Quick start

```bash
python3 -m venv ~/venvs/mast && ~/venvs/mast/bin/pip install "mcp>=1.7" pytest hypothesis
cd ~/mast
~/venvs/mast/bin/python -m mast.cli --version
~/venvs/mast/bin/python -m mast.cli config check examples/policy-labhand.toml
```

Claude Code (`.mcp.json` of the analysis project):

```json
{"mcpServers": {"lab": {"command": "/Users/you/venvs/mast/bin/python",
  "args": ["-m", "mast.cli", "serve", "--config", "/Users/you/mast/examples/policy-labhand.toml"],
  "cwd": "/Users/you/mast"}}}
```

Once installed, the `mast` entry point (`mast serve --config ...`) does the same.

## Docs

- [docs/ENVELOPE.md](docs/ENVELOPE.md): envelope format, escaping rules, quarantine, audit log schema
- [docs/POLICY.md](docs/POLICY.md): policy TOML, channels, gate, budgets, indicators, pinning, redaction, taint store
- [docs/TRIPWIRES.md](docs/TRIPWIRES.md): honeytools and canary secrets, and what an attacker tries next
- [docs/research/prior-art-gateway.md](docs/research/prior-art-gateway.md): why a thin proxy on the official SDK

## Tests

```bash
~/venvs/mast/bin/python -m pytest -q tests/gateway
```

Works with both MCP SDK lines (mcp 1.x and 2.x); tested on macOS arm64.

## Licence

Open core: everything outside `premium/` is Apache-2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE));
`premium/` (empty in v1) is reserved for AGPL-3.0-or-later-or-commercial modules. See
[LICENSING.md](LICENSING.md).
