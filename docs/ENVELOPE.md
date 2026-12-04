# The Mast envelope and the audit log

Mast rewrites every text item an **untrusted** tool returns into an envelope: trusted header
lines written by Mast, then a block that holds the sample-derived text with every line prefixed
and every dangerous character made visible. Trusted tools pass through unchanged.

The guarantee is deterministic (no model, no detection in the loop) and is proved by property
tests (`tests/gateway/test_gw_envelope.py`, Hypothesis, every code point including lone
surrogates) plus a hand-written adversarial corpus (`tests/gateway/test_gw_envelope_corpus.py`):

> For **any** input string, the envelope has exactly one opening and one closing boundary line at
> column 0, every other line inside starts with `│ `, no Unicode line break survives inside a
> content line, and un-escaping the block reproduces the shown input exactly.

## Shape

```
[mast] tool=<upstream>.<tool> call=<call_id> channel=untrusted sha256=<hex> chars=<n> shown=<a>-<b> truncated=<true|false> status=<ok|error> findings=<k>
[mast] finding rule=<rule_id> family=<family> at=<offset> len=<len> severity=<s>
[mast] findings_more=<k>
[mast] eol=crlf
[mast] <other trusted notes>
<<<MAST-DATA <token>
│ <content line 1>
│ <content line 2>
MAST-DATA <token>>>>
```

| field | meaning |
|---|---|
| `tool` | upstream name and the upstream's own tool name |
| `call` | Mast's call id for this session (`c1`, `c2`, ...); the audit log uses the same id |
| `sha256` | SHA-256 of the **whole** raw text, UTF-8 (lone surrogates encoded as-is, `surrogatepass`) |
| `chars` | length of the whole raw text in code points |
| `shown` | the code-point range `[a, b)` of the raw text the block covers |
| `truncated` | `true` when `shown` is not the whole text (budgets) |
| `status` | `error` when the upstream reported an error (`isError` or a JSON-RPC error) |
| `findings` | number of indicator findings (max 16 lines, then `findings_more`) |

Header values are restricted to `[A-Za-z0-9_.:/@+-]`; anything else (a space, `=`, a line break
in a hostile tool name) is written as `\u{XXXX}`, so no value can add a field or a line.

`token` is `secrets.token_hex(16)`, new for every envelope. Status, truncation and sizes appear
**only** in the header, never inside the block: a sample's own "token limit reached", "disk full"
or "analysis complete" is visibly sample content.

Trusted notes Mast may add (each one line, starting with `[mast] `):

- `[mast] eol=crlf`: the shown text used CRLF for every line break (see below);
- `[mast] note indicators=unavailable: ...` (once per session), `[mast] note indicators scan_failed:<Type>`,
  `scan_timeout (...)` (the scanner used up the result's cap) or `scan_queue (...)` (the result waited too long behind
  other results' scans); `[mast] note semantic ...` has the same reasons; for `scan_queue` and
  `scan_failed` its words are only `(unscanned part treated as high)`. The unscanned part is a `high` finding each time;
- `[mast] budget <cap>=<value> reached: shown a-b of n chars`;
- `[mast] quarantine handles=H3,H4 expand_with=mast_expand` (or `expand=disabled
  (budgets.expansions=0)` when the policy allows no expansion), `[mast] remainder handle=H5 chars=n`;
- `[mast] note handles_evicted=H1,H2`, `[mast] note handle H5 stores only the first n of m chars`;
- `[mast] structuredContent converted to JSON text`, `[mast] content type=<t> converted to JSON text`;
- for `mast_expand`: `[mast] expand handle=H3 of call=c7 tool=<upstream.tool> expansions_left=n`;
- `[mast] session compromised: tripwire=<kind>:<name> at call=<id>`: a tripwire fired earlier in
  this session (docs/TRIPWIRES.md). It is in the header of every later envelope; every other
  later result (trusted tools, Mast's own messages) gets it as a leading text item;
- `[mast] redacted lines=<n> by policy (redact.line_sha256)`: lines replaced by redaction markers;
- `[mast] note pin=<changed|new> tool=<u.t>: ...`: the tool's definition differs from its pin
  (`pinning = "warn"`);
- `[mast] note pinning hidden_tools=<u.t>(changed),...` (when the set of hidden tools changes):
  tools hidden by `pinning = "enforce"`;
- `[mast] note disabled_tools=<name>,...` (when the set changes): tools disabled by a name
  collision (POLICY.md);
- `[mast] note upstream_error: the call failed; the upstream's error text is shown below as
  untrusted data (it may echo the call's inputs)`: a **trusted** tool's call failed (see
  "Trusted messages").

Header, notes and boundary lines are charged to the budgets together with the block (POLICY.md,
Budgets). Items of a result beyond `budgets.result_items`, or that no longer fit even as an
empty envelope, are not enveloped; one trusted text item after the envelopes says
`[mast] budget <cap>=<n> reached: N more content items withheld (M chars) tool=... call=...`.

## Escaping inside the block

| input | rendered | why |
|---|---|---|
| every line | prefixed with `│ ` (U+2502 + space) | no content line can sit at column 0 |
| LF | line break | |
| CR (alone, or in mixed line endings) | `\u{000D}` | CR overwrite tricks stay visible |
| CRLF, when **every** break in the shown text is CRLF | line break, plus header `[mast] eol=crlf` | Windows output stays readable; round trip stays exact |
| C0 controls except TAB, DEL, C1 controls (ANSI/CSI/OSC, NEL) | `\u{XXXX}` | |
| bidi controls U+202A–202E, U+2066–2069, U+200E, U+200F, U+061C | `\u{XXXX}` | |
| zero-width U+200B–200D, U+2060, U+FEFF | `\u{XXXX}` | |
| line / paragraph separators U+2028, U+2029 | `\u{XXXX}` | they are line breaks to many readers |
| other invisible format characters: U+00AD, U+034F, U+115F–1160, U+180E, U+2061–2064, U+206A–206F, U+3164, U+FFA0, U+FFF9–FFFB, noncharacters U+FFFE/FFFF | `\u{XXXX}` | invisible-text smuggling |
| variation selectors U+FE00–FE0F, U+E0100–E01EF | `\u{XXXX}` | payload smuggling in emoji |
| tag characters U+E0000–E007F | `\u{XXXXX}` | ASCII smuggling |
| lone surrogates U+D800–DFFF | `\u{XXXX}` | |
| `<\|` and `\|>` | `<\u{7C}` and `\u{7C}>` | chat-template markers |
| `MAST-DATA` | `MAST\u{2010}DATA` | boundary keyword |
| `⟦` (U+27E6) | `\u{27E6}` | content can never forge a quarantine handle line |
| `\` followed by `u{` | `\u{005C}` | makes every `\u{..}` in the block an escape Mast wrote |

**Redaction markers.** With `[redact] line_sha256` (POLICY.md, Redaction) a chosen line is
replaced, before scanning and budgets, by the marker `⟦redacted sha256=<first 12 hex>⟧`, shown
raw in the block (`│ ⟦redacted sha256=1a2b3c4d5e6f⟧`). Content can never produce a raw `⟦`, so the
marker cannot be forged; a line's kept trailing CR is shown as `\u{000D}` after it. The header's
`sha256`, `chars` and offsets describe the redacted text, and un-escaping the block reproduces
the redacted text exactly (property-tested).

Nothing is deleted: the analyst still sees the attack. Ordinary backslashes (Windows paths) are
left alone. The exact set is `mast.envelope.ESCAPED_CODEPOINTS`.

**Un-escaping** (`mast.envelope.unescape_lines`, `unescape_block`, `parse`): strip `│ ` from each
line, replace `MAST\u{2010}DATA` by `MAST-DATA` and every other `\u{HEX}` by its code point, join
the lines with LF (CRLF when the header says `eol=crlf`). `parse(rendered)` returns the header
fields, findings, notes, token and the un-escaped text.

## Other content types

- **Images / audio** from untrusted tools: validated (allow-listed mime type, strict base64,
  matching magic bytes; POLICY.md) and forwarded with Mast's canonical `mimeType`, preceded by a
  trusted text item
  `[mast] the next image is untrusted sample content tool=... call=... mime=... base64_chars=n`,
  or replaced by `[mast] image dropped by policy ...` with `untrusted_images = "drop"`, or by
  `[mast] budget <cap>=<n> reached: image dropped ...` when a media budget is exhausted
  (see POLICY.md, Budgets), or by `[mast] image dropped: <problem> ...` when invalid; several
  drops for the same reason in one result: the first line plus
  `[mast] note N more image items dropped (<reason>) tool=... call=...`.
  Text inside pixels cannot be escaped; say so to the agent, or drop.
- **Embedded resources, resource links, other types**: serialised to JSON and enveloped as text.
- **`structuredContent`**: removed (the agent gets the enveloped text). With
  `keep_structured = true` every string leaf and key is escaped individually (`escape_line`, so a
  newline becomes `\u{000A}`), its size is charged to the budgets, and it is dropped with a
  trusted `[mast] structuredContent dropped ...` item when it does not fit. The upstream's `outputSchema` is never advertised for untrusted
  tools, since the result is rewritten.
- The upstream result's `_meta` is dropped for untrusted tools.

## Quarantine mode

With `mode = "quarantine"`, inside the block any line longer than `quarantine.max_inline_chars`
(default 512) or overlapping a `high` severity finding is replaced by a handle line (consecutive
lines share one handle):

```
│ ⟦H3 chars=<n> lines=<m> sha256=<first 12 hex of the segment> families=<comma list or ->⟧
```

When a per-result or session budget truncates a result, the remainder also becomes a handle.
`mast_expand(handle, start=0, length=2000)` (a trusted Mast tool, listed only in quarantine mode
and only while `budgets.expansions > 0`; with `expansions = 0` it does not exist and handles are a
structure-only view Mast enforces)
returns `segment[start:start+length]` as a new envelope (`tool=mast.expand:<upstream.tool>`,
`chars`/`sha256` describe the whole segment, `shown` is the slice, findings are re-scanned with
offsets into the segment). Expansions are audited and capped (`budgets.expansions`). Handles
live for the session in a bounded store (`quarantine.max_handles`, `quarantine.store_chars`);
eviction is reported in the header of the result that caused it, and `mast_expand` of an evicted
handle says so. Handles of the result being rendered are never evicted by each other, so a handle
line is never shown already dead.

## The tool list

Tool definitions an upstream lists also reach the agent outside any envelope. Mast re-exposes
only validated names (`[A-Za-z0-9_.-]{1,64}`), escaped and capped titles, descriptions and
input-schema strings, the four MCP boolean hints, and its own `_meta` keys
`io.mast/channel` / `io.mast/consequential`; untrusted tools' descriptions end with Mast's note
about the envelope, and a tool whose metadata the indicators flag gets
`[mast] note: indicators flagged this tool's own description/schema text (families=...)`.
Details in POLICY.md, "Tool metadata is untrusted text".

## Trusted messages

Errors Mast produces itself (unknown tool, disabled tool, gate denial, upstream timeout, upstream
not running, upstream result too large, arguments over `max_argument_bytes`, budget refusal of `mast_expand`) are single `[mast] ...`
text items with `isError: true` and no envelope. They carry only Mast's own words and values
(tool names are validated, the rest is escaped); a failed upstream start shows only the error
type unless the OS wrote the text (the full text is on stderr).

An upstream's own error text (an `isError` result or a JSON-RPC error message) is always enveloped
with `status=error`, for **trusted tools too**: that text comes from the upstream and often echoes
the call's inputs, which the agent may have copied from sample output, so it never appears on a
`[mast] ` line. A trusted tool's failed call therefore taints the session like any untrusted
result (a consequential call after it needs confirmation) and appears in the confirmation's
untrusted history; its header carries `[mast] note upstream_error: ...`. Successful results of
trusted tools still pass unchanged.

## Audit log

JSONL, one object per line, one file per session (default `~/.mast/audit/<session>.jsonl`,
directory 0700, file 0600, append-only). Written with `ensure_ascii`, so control characters and
lone surrogates in values stay `\u` escapes and a record is always one line.

```json
{"v":1,"ts":"2026-11-22T04:33:08.233+00:00","session":"20261122T043308Z-caf3be7f","event":"result",
 "call":"c1","upstream":"stub","tool":"echo","channel":"untrusted","status":"ok","chars":18,
 "shown":[0,18],"truncated":false,"findings":[{"rule_id":"R1","family":"instruction_to_ai",
 "offset":6,"length":28,"severity":"high"}],"mode":"envelope","elapsed_ms":1}
```

| key | events | meaning |
|---|---|---|
| `v` | all | schema version, `1` |
| `ts` | all | ISO-8601 UTC, milliseconds |
| `session` | all | session id (`<UTC time>-<8 hex>`) |
| `event` | all | `call` \| `result` \| `expand` \| `gate` \| `budget` \| `note` \| `tripwire` \| `pins` |
| `call` | most | Mast call id |
| `upstream`, `tool` | call, result, gate, note (a refused call) | where the call went, or would have gone |
| `args_sha256` | call, gate, note (a refused call) | SHA-256 of the canonical JSON of the arguments (sorted keys) |
| `channel` | call, result, gate, expand | `trusted` \| `untrusted` |
| `chars`, `shown`, `truncated` | result, expand, budget | as in the header (`shown` is a list of ranges when a result had several text items) |
| `findings` | result, expand | `[{rule_id, family, offset, length, severity}]` |
| `semantic` | result, expand | only with `[semantic]` on: `{model, quarantine_level, flag_level, findings: [{item, rule_id, family, offset, length, severity, line}], flagged, quarantined, errors: [{item, error}]}` (docs/POLICY.md, "Semantic layer"); quarantine-level findings also appear in `findings` |
| `mode` | call, result, expand | `envelope` \| `quarantine` |
| `gate` | call, gate | `{action, reason}` (`gate` events add `facts`; once a confirmation ended these include `confirmation_outcome` and `confirmation_waited_ms`, the milliseconds from the question to the answer (`null` if nobody was asked or the retry's state is unknown), `confirmation_action` when the client answered but did not allow the call, and on protocol 2026-07-28 `confirmation_asked_in`; values: [POLICY.md](POLICY.md) "When the answer is not a yes") |
| `status` | result | `ok` \| `error` \| `timeout` \| `unavailable` \| `oversize` (discarded by `max_message_bytes`) |
| `elapsed_ms` | result, expand | wall time of the call |
| `handle`, `of_call` | expand | which handle, from which call |
| `note` | note, budget, expand | short Mast text |
| `content` | result, expand | raw text, **only** with `audit_content = true` |
| `redacted` | result | number of lines replaced by redaction markers (absent when 0) |
| `tripwire` | tripwire | `{kind: honeytool\|canary, name, first, on_trip, canary_sha256}`: `name` is the honeytool or the canary's label (`policy-<n>`, `file-<n>`, `session`), never the secret; `first` is false for later trips (the session status keeps the first) |
| `pin` | pins | `{status: changed\|new, mode}`; `pins` events are written when a tool is hidden or flagged, when a hidden tool is called, and when a pin file is unusable |

A `gate` event is written for every consequential call and every call that is not plainly
allowed (so also for one the human had to confirm). A tripping call writes a `tripwire` event (with `args_sha256`) and no `call` or `result`
event: it is never forwarded. Neither does a call refused for NaN or Infinity in its arguments: it
writes a `note` event `call refused: NaN or Infinity in the arguments`. So do a call with a tool name over
1024 characters, one whose canary search passes its work limit (TRIPWIRES.md), and a call over
`max_argument_bytes` (`call refused: arguments of N bytes over max_argument_bytes=M`, without
`args_sha256`; `upstream` and `tool` only for a known tool). A session ended by `on_trip = "terminate"` ends with a `note`
event `session terminated by tripwire <kind>:<name>`. Consumers must ignore unknown keys; new keys may appear without a version bump, a
change of meaning bumps `v`. Raw sample content is never logged unless `audit_content = true`
(hashes and offsets only).
