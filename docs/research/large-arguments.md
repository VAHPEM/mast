# Large tool arguments

Measured 2026-12-04: one `tools/call` with about 20 MB of arguments through `mast serve`, on the tree after the
question and non-finite changes below (base `3203d33`). macOS 15.5 arm64, Python 3.12.5, mcp 2.3.0, stub
upstream, default (secure) policy, tainted session, confirmation accepted at once. **The host was not idle**
(load average 17-26), so repeated runs differ by up to about 2x. Linux and mcp 1.x: untested.

Method: thread CPU time of each function inside the gateway process (parts over 0.02 s kept), and the longest
gap of a 20 ms heartbeat on its event loop ("stall"). One run per row below; the stall is what other calls wait.

Shapes: `string` = one string of `x`; `words` = English words; `b64` = base64-like text; `list` = about 3.3
million short strings. "canary" = `[tripwire] session_canary = true` (as in the labhand example policies); with
no canary configured the search returns at once.

| shape, 20 MB | wall | longest stall |
|---|---|---|
| string | 1.0 s | 0.40 s |
| words | 0.6 s | 0.29 s |
| b64 | 1.2 s | 0.39 s |
| list | 6.6 s | 1.6 s |
| string, canary | 5.3 s | 2.8 s |
| words, canary | 7.4 s | 3.7 s |
| b64, canary | 6.0 s | 3.0 s |
| list, canary | 3.1 s | 1.0 s |

(Wall includes the client and the upstream; for `list` it varied from 3 to 8 s between runs.)

## Parts over 0.2 s

| part | CPU | shape | state |
|---|---|---|---|
| tripwire / canary search, ran twice per call | 1.8-2.9 s each (string, words, b64); 0.4-0.6 s each (list) | canary | now run once; open, see below |
| confirmation question | about 3 s before | all | fixed: 0.13-0.18 s, `list` 0.3-0.5 s |
| NaN / Infinity check | 0.5 s before (once 1.7 s) | list | fixed: 0.1 s |
| the SDK parsing the client's message | 0.4-0.6 s | list | SDK |
| arguments hash (`args_sha256`, computed twice) | up to 0.2 s each | list | left |

Under 0.2 s in every run: gate check, audit writes (hashes only), taint (it records results, it does not search
arguments), the SDK serialising the call for the upstream, garbage collection.

The tripwire search spends most of its time looking for base64 / hex layers (`decode_layers` in `mast/taint/`;
in a profile of the `string` shape 5.3 of 5.6 s for the echo and the measured call together). The table was measured
while `Gateway.call` and `Gateway._call` both ran the search. That also lost a canary split across two calls; the
gateway now searches once per call. Re-run of the canary rows with one search (load average about 9-19):

| shape, 20 MB, canary | search CPU | wall | longest stall |
|---|---|---|---|
| string | 2.4 s | 3.2 s | 2.5 s |
| words | 2.9 s | 3.4 s | 2.9 s |
| b64 | 2.2 s | 2.8 s | 2.3 s |
| list | 0.7 s | 4.8 s | 0.8 s |

The cost of that one search is left as it is (it is `decode_layers` in `mast/taint/`); the size limit below
shortens it, and "Worst shapes under the limit" says what is left.

## Argument size limit

The measurements above had no limit on what a client sends (`max_message_bytes` caps upstream -> Mast messages
only): a client could hold up every other call for seconds per message and grow the gateway's memory (peak RSS 74 MB
for a tiny call, up to 480 MB for the `list` shape, 490 MB for a 100 MB string).

Now built: `[budgets] max_argument_bytes`, default 4000000 UTF-8 bytes of the arguments' JSON (`docs/POLICY.md`).
A larger call is refused before the tripwire search, the hashes, the gate and any wait for the scanners.

Same method, same host (load average 7-16). "Before" = the same tree with the limit raised to 40000000, so it does not
refuse; "default" = the limit as shipped. 4 MB rows are just under the limit (accepted, the largest the default
lets through; `list` is 3.3 MB of JSON). One run each.

| shape | canary | 4 MB, accepted: wall / stall | 20 MB before: wall / stall | 20 MB default (refused): wall / stall |
|---|---|---|---|---|
| string | no | 0.13 / 0.07 s | 0.59 / 0.33 s | 0.16 / 0.05 s |
| words | no | 0.12 / 0.06 s | 0.52 / 0.26 s | 0.30 / 0.07 s |
| b64 | no | 0.14 / 0.06 s | 0.59 / 0.26 s | 0.16 / 0.06 s |
| list | no | 0.34 / 0.12 s | 2.6 / 1.1 s | 0.93 / 0.49 s |
| string | yes | 0.49 / 0.40 s | 3.0 / 2.4 s | 0.15 / 0.04 s |
| words | yes | 0.80 / 0.65 s | 3.1 / 2.6 s | 0.15 / 0.04 s |
| b64 | yes | 0.69 / 0.58 s | 3.4 / 2.8 s | 0.15 / 0.05 s |
| list | yes | 0.73 / 0.20 s | 3.2 / 0.95 s | 0.95 / 0.56 s |

Peak RSS: 93-177 MB for the accepted rows, 138 MB for a refused string, 490-560 MB for the refused `list`.

What the limit does not do: the MCP SDK reads and parses the whole message before Mast sees the call (0.4-0.5 s of
the loop and most of the memory for the refused 20 MB `list`), so a still larger message still costs in proportion.
Capping that needs a limit on the stdio line; not built. Measuring the size is one JSON dump of the arguments.

## Worst shapes under the limit

The tables above are four shapes, not a worst case. CPU time of the canary search alone, one call just under 4 MB
(load average about 7-11):

| shape | outcome | CPU |
|---|---|---|
| one string of short base64 blobs | searched | 3.7 s |
| one string of short hex blobs with XOR key hints | searched | 2.9 s |
| one string of short XORed hex blobs | searched | 1.3 s |
| 40 strings of short base64 blobs | refused | 1.9 s |
| 10000 strings of 79 `\x` escapes | refused | 1.3 s |
| 10000 strings of 11 XORed hex blobs (19 s before the work limit) | refused | 0.9 s |
| 6000 SHA-256 hashes as separate strings | searched | 0.6 s |
| 8000 SHA-256 hashes as separate strings | refused | 0.7 s |

The decoder's limits are per string, so the work of all strings but the costliest is now limited too
(`MAX_SEARCH_WORK`, TRIPWIRES.md). One string is never refused, so that no canary found before is missed: the first
rows stay over 2 s, and a lower `max_argument_bytes` lowers them about in proportion. The limit counts work
units, never time. An unknown tool name over 1024 characters is refused unread (before: an 8 MB name was searched,
and escaping a 20 MB one took up to 6.7 s).

## What changed

- The question escapes only the start of a long value when the arguments are over 256000 characters of JSON
  (`docs/POLICY.md` "Confirmation message").
- The NaN / Infinity check uses the JSON C encoder instead of a walk in Python.
- Calls over `max_argument_bytes` are refused (above); a honeytool call still trips.
- The canary search of one call has a work limit, and a very long tool name is refused (above).
