# Mast policy (TOML)

`mast serve --config <policy.toml>` and `mast config check <policy.toml>` read one TOML file.
Unknown keys are errors (a typo such as `chanel = "trusted"` is rejected rather than silently
ignored). `~` at the start of paths and `${VAR}` (from Mast's own environment; an unset variable
is an error) are expanded in `command`, `args` starting with `~`, `cwd` and `env` values.
A complete example: [`examples/policy-labhand.toml`](../examples/policy-labhand.toml).

```toml
mode = "envelope"            # "envelope" (default) | "quarantine"
prefix = true                # omit = auto: "<upstream>__<tool>" names when more than one upstream
untrusted_images = "pass"    # "pass" (with a trusted note) | "drop"
keep_structured = false      # true: keep structuredContent of untrusted tools, every string leaf escaped
audit_content = false        # true: raw sample text goes into the audit log too

[budgets]                    # per session (one Mast process = one client session)
session_chars = 2000000      # untrusted chars delivered inline, all calls together
result_chars = 100000        # per result; the rest is truncated (and a handle in quarantine mode)
expansions = 200             # mast_expand calls
result_media = 8             # untrusted images/audio passed per result
session_media = 200          # ... per session
result_media_chars = 4000000 # base64 chars of passed media per result
session_media_chars = 40000000  # ... per session

[quarantine]
max_inline_chars = 512       # longer lines become handles
max_handles = 1000           # bounded store; oldest evicted first, eviction reported
store_chars = 20000000

[indicators]
module = "mast.indicators"   # contract: scan(text, *, max_findings) -> list[Finding]
max_findings = 64
max_scan_chars = 1000000     # only this prefix of a result is scanned
scan_timeout_ms = 2000       # time cap for scanning one result (worker process)

[audit]
enabled = true
path = "~/.mast/audit/{session}.jsonl"

[gate]
plugin = ""                  # "package.module:ClassName"; other keys of [gate] go to Class(options)

[upstreams.labhand]          # one table per upstream stdio MCP server
command = "~/venvs/lab/bin/python"
args = ["-m", "labhand.mcp_server"]
cwd = "~/labhand"
default_channel = "untrusted"   # omit = untrusted
timeout = 900                   # seconds per call (default 120)

[upstreams.labhand.env]      # added to a minimal default environment (HOME, PATH, ...);
LABHAND_ENV = "~/labhand/.env"   # Mast's own environment is NOT inherited wholesale

[upstreams.labhand.tools.vm_status]
channel = "trusted"
[upstreams.labhand.tools.vm_revert]
consequential = true
```

Upstream names: letters, digits, `_`, `-`, no `__`, at most 48 characters. `mast_expand` is
reserved; with `prefix = false` two upstreams exposing the same tool name is a startup error.

## Channels

Every upstream tool is `trusted` (passed through unchanged) or `untrusted` (enveloped, see
[ENVELOPE.md](ENVELOPE.md)). Precedence, first match wins:

1. policy: `[upstreams.<u>.tools.<tool>] channel = ...`;
2. the upstream's tool `_meta`: `"io.mast/channel": "trusted" | "untrusted"` (any other value is
   ignored, `config check` warns);
3. `[upstreams.<u>] default_channel`;
4. `untrusted` (secure default: unknown and future tools are untrusted).

`consequential` (drives the gate): policy `consequential = true|false` > `_meta`
`"io.mast/consequential": true|false` (a real boolean) > `false`.

The upstream server's code is trusted to describe its own tools: it may declare a tool trusted
through `_meta`. The policy override exists for when you disagree. Mark a tool trusted only when
its output is produced by the tool itself and carries no sample-derived text (a VM power state,
yes; command output, file content, decompiler output, window titles, UI trees, screenshots, no).

`mast config check` starts the upstreams and prints every tool's effective channel and where it
came from (`policy`, `meta`, `upstream_default`, `secure_default`), plus warnings for policy
entries naming tools the upstream does not list.

## Gate

Before each forwarded call Mast builds a `CallContext(session_id, call_id, upstream, tool,
arguments, tool_meta, channel, consequential, tainted)` (`tainted` = some untrusted content has
been delivered in this session) and calls `gate.check(ctx) -> Decision(action, reason, facts)`
(`mast/gateway/gate.py`; sync or async). Actions:

- `allow`: forward;
- `deny`: not forwarded; the agent gets `[mast] gate denied call=... tool=...: <reason>`;
- `confirm`: Mast asks the human through MCP elicitation, showing only Mast-computed facts
  (tool, channel, each argument on its own line with its own cap and a warning when anything
  was shortened, the untrusted results that preceded the call with their finding families),
  never text from the agent's reasoning. Accept with `approve = true` ->
  forward; decline, cancel, `approve = false`, a client without elicitation or a failed
  elicitation -> deny.
  On handshake-era connections the question is an `elicitation/create` request to the client.
  On protocol 2026-07-28 connections (which have no server-to-client requests) Mast returns
  an `InputRequiredResult` with one form elicitation under the key `mast_confirm` and a
  `requestState`; the client asks the human and retries the same call with the answer. The
  request state is a random single-use nonce kept only in Mast's memory (at most 32
  outstanding, 600 s lifetime), bound to the exposed tool name and the sha256 of the
  arguments. On the retry the gate runs again (a `deny` still wins); a state that is unknown,
  expired, already used, or issued for another tool or other arguments, or a retry without an
  answer, -> deny. The audit log gets a `gate` event with `action = "confirm"` when the
  question is sent, and the retry's decision carries `facts.confirmation_asked_in = <call>`.
  (mcp 1.x has no 2026-07-28 support; there only the request path exists.)

The default gate: consequential tool in a tainted session -> `confirm`, otherwise `allow`. A plugin
(`[gate] plugin = "pkg.mod:Class"`) replaces it; it is built as `Class(options)` with the other keys
of `[gate]`. A plugin that raises or returns something other than a `Decision` denies the call
(fail closed). Every consequential or non-allowed call writes a `gate` audit event.

## Budgets (tactic A13, economic denial of service)

Budgets count what the agent actually receives: the rendered block, escapes, the `│ ` prefix
and line breaks included (each block line costs its escaped length + 3), not raw characters. So
1,000 zero-width characters (8 rendered chars each) cannot deliver 8,000 chars against a
1,000 budget, and in quarantine mode a result of bare newlines still pays for every line.
`result_chars` caps one result (all its text items together); `session_chars` caps all calls
together; `expansions` caps `mast_expand` calls (an expansion that returns nothing is not
counted). With `keep_structured = true` the escaped structured content is charged too, and
dropped with a trusted note when it does not fit. Reaching a cap is reported in the trusted
header (`[mast] budget ... reached: shown a-b of n chars`, `truncated=true`) and as a `budget`
audit event. Text behind quarantine handles costs only its handle line until it is expanded.
Untrusted images and audio have their own budgets, in count and in base64 characters, per
result (`result_media`, `result_media_chars`) and per session (`session_media`,
`session_media_chars`): a sample-controlled UI cannot burn tokens through screenshots. An item
that does not fit is dropped (never cut) and replaced by a trusted
`[mast] budget <cap>=<n> reached: image dropped tool=... call=... mime=... base64_chars=n` line,
plus a `budget` audit event; later smaller items may still fit. Media dropped by
`untrusted_images = "drop"` or without base64 data cost nothing.

## Indicators

`[indicators] module` is imported once at start. When it is missing or raises on import, Mast
keeps working with no findings and says so once (`[mast] note indicators=unavailable ...`, and a
`note` audit event). A scan that raises gives `[mast] note indicators scan_failed:<Type>` for that
item. Findings are a signal shown in the header; quarantine mode also hides lines that carry a
`high` finding. No guarantee depends on them.

Scans run in a separate worker process (`python -m mast.gateway.scan_worker`, started with
the gateway, JSON lines over pipes), never on the gateway's event loop. A thread would not do:
CPython's `re` engine holds the GIL for a whole match, so one catastrophic regex in a thread
stalled the loop for its full run in a measurement. `scan_timeout_ms` caps all scans of one
result together (and each `mast_expand`). When the cap is hit, Mast kills the worker, starts a
fresh one for the next scan, and reports `[mast] note indicators scan_timeout (...)` in the
header plus a `note` audit event; the item gets no findings, while the escaping is unchanged. If
the worker fails to start three times in a row, scanning stops for the session
(`scan_failed:worker_unavailable`). Findings coming back from the worker are type-checked
before use.
