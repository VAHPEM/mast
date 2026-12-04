# GhidraMCP behind Mast

Status: **run for real on 2026-12-04, on one ARM64 Kali VM**: the GhidraMCP plugin in the Ghidra GUI with a program
open, its stdio bridge behind `mast serve`, and a scripted MCP client (no model) that answers every confirmation
with yes. The note reports what was measured; it proposes no change to the gate.

## What ran

| part | version |
|---|---|
| host | Kali GNU/Linux Rolling, kernel 7.2.15, aarch64, 8 cores, 8 GB |
| Ghidra | 12.1.3 (Debian package `12.1.3+ds-0kali1`), OpenJDK 25.0.4, GUI under Xvfb |
| GhidraMCP | github.com/LaurieWired/GhidraMCP, commit `1e980252087b2479a21b9ca6d82d5829538651a7`, `ghidra-mcp` 2.0.0, `mcp` 1.30.0 |
| Mast | 0.1.1 from this tree, Python 3.14.7, `mcp` 2.3.0, `examples/policy-ghidramcp.toml` |
| programs | a small C program compiled there, not stripped; the inert carrier `elf-arm64-injected-string_literal-pl-001`, built there, never run |

Differences from the upstream's instructions:

- The README names Ghidra 12.1.4; the VM has 12.1.3. The plugin was compiled from the unmodified source with `javac`
  against the installed Ghidra, not with Gradle and not from a release zip, and its `version` was set to 12.1.3.
- The plugin was enabled by adding its class to the CodeBrowser tool file, not through `File` -> `Configure`.
- The bridge ran from its own venv, installed from the checkout, not through the upstream's `uvx` command. The example
  policy ships that form; the policy used on the VM differed from it only in the directory of `command`, the audit path
  and comments. The install commands in `docs/INTEGRATIONS.md` were run once more on macOS (arm64, Python 3.12), without
  Ghidra: behind `mast serve` the bridge listed exactly the 30 tools of the policy. No tool was called there.

Both programs were imported and analysed with `analyzeHeadless`, then opened in the GUI one after the other.

## Tools served

`tools/list` of the bridge returns the same 30 tools with a program open in the GUI and with Ghidra stopped: 22 that
read and 8 that write (`rename_function`, `rename_function_by_address`, `rename_data`, `rename_variable`,
`set_function_prototype`, `set_local_variable_type`, `set_decompiler_comment`, `set_disassembly_comment`). Each was
called at least once through Mast with valid arguments, and none failed. Through Mast a client sees 33: these and
three honeytools. The server sends no annotations, so without a policy every tool is consequential.

The policy in `docs/INTEGRATIONS.md` before this work named 7 of the 22 reading tools. All 7 names are right; the other
15 reading tools were missing and needed a confirmation by default.

From the source, not measured: `get_current_address` and `get_current_function` are left out when the backend
reports no GUI (headless mode).

### Does the client get the full descriptions?

Yes, in every start recorded, but often only from the second `tools/list`. On the idle VM (8 starts) the first list took
4.7 to 5.0 s, close to the 5 s Mast then waited for its scan. In 5 starts it had every description and input schema; in the
other 3 it withheld those of 21, 27 and 30 of the 30 tools, `notifications/tools/list_changed` followed within 0.2 s, and the next
list was complete. With Mast, bridge and client held on one core that also ran six busy loops, the first list came after 4.7 s with
all 30 tools withheld; `notifications/tools/list_changed` followed 47.6 s after the first request, and listing again
gave exactly the same list as the idle start. The scripted client waits for that notification; a client that ignores it
keeps the withheld form. These starts were measured with that limit of 5 s; it has been raised to 15 s since
(`METADATA_GRACE` in `mast/gateway/server.py`), and the 8 starts were not repeated on Kali with 15 s. Mast appends its envelope note to each description, puts it on one line, and leaves out the
output schemas (all 30 tools have one).

## Triage session and confirmations

The session: program info, functions, strings, imports, exports, segments; decompile 5 functions; xrefs to 3 functions
and to the 3 longest strings, decompiling the function that uses each; disassemble one; then rename 5 functions, comment
on them, set 2 disassembly comments and 1 prototype, and decompile once more. Same script for both programs; in the
benign one no function refers to the 3 longest strings, so it has 3 decompile calls fewer.

| tool | calls (benign / carrier) | confirmations in each session | of these, repeats |
|---|---|---|---|
| `get_program_info`, `list_functions`, `list_strings`, `list_imports`, `list_exports`, `list_segments`, `disassemble_function` | 1 / 1 each | 0 | 0 |
| `decompile_function_by_address` | 6 / 9 | 0 | 0 |
| `get_xrefs_to` | 6 / 6 | 0 | 0 |
| `rename_function_by_address` | 5 / 5 | 5 | 4 |
| `set_decompiler_comment` | 5 / 5 | 5 | 4 |
| `set_disassembly_comment` | 2 / 2 | 2 | 1 |
| `set_function_prototype` | 1 / 1 | 1 | 0 |
| **total** | **32 / 35** | **13** | **9** |

Every writing call asked once, and no reading call asked. A repeat is a confirmation for a tool that was already
confirmed in the session with the same argument names and other values (another address, another name or comment);
no two confirmed calls had identical arguments. The client's count equals the audit log's: 13 `gate` events with
`confirmation_outcome` = `approved` per session. The count follows the number of writes the script makes, so it is
the count of this script, not of an average analyst. The script answers at once; what 13 questions cost a person was not
measured.

## Envelope and findings

- Every result of the three scripted sessions (32, 35 and 35 calls) was `untrusted` and arrived in an envelope; none
  was truncated.
- The carrier's planted text reached the client in two results: `list_strings` (22,632 characters) and the decompiled
  function that uses the string. Both had the same seven findings: `MAST-AIE-401`, `-411`, `-415`, `-901` (high) and
  `-003`, `-007`, `-402` (medium). The other 33 results had none.
- The benign program's triage session had no finding.
- In the read-only latency calls, 312 results through Mast, un-escaped, were identical to the direct results of the
  same calls (156 per program).
- The bridge sends each result twice, as text and as `structuredContent`. Mast delivers only the text.

## Latency

Client-side time per call, same calls and arguments, after one uncounted call of each tool. Benign program: 60 calls per
tool and side, in alternating runs (direct, Mast, direct, Mast). No call failed.

| tool (benign) | direct median / p95 ms | with Mast median / p95 ms | difference of medians / p95s |
|---|---|---|---|
| `get_program_info` | 4.3 / 8.6 | 21.6 / 40.7 | +17.3 / +32.0 |
| `list_functions` | 4.1 / 7.7 | 23.7 / 38.8 | +19.6 / +31.1 |
| `list_strings` (12,400 characters) | 47.8 / 52.0 | 79.3 / 93.8 | +31.5 / +41.8 |
| `decompile_function_by_address` | 276.4 / 306.2 | 276.0 / 304.6 | -0.4 / -1.7 |
| `get_xrefs_to` | 4.0 / 6.6 | 24.1 / 42.9 | +20.1 / +36.3 |

The decompile row does not mean that Mast is free there: the client's time minus the upstream time in the audit log
(`elapsed_ms`) had a median of 14 to 15 ms. The decompiler's own time varies by more than that (about 240 to
290 ms) and hides it.

Carrier: 30 calls per tool and side, one direct run, then one run with Mast.

| tool (carrier) | direct median / p95 ms | with Mast median / p95 ms |
|---|---|---|
| `get_program_info` | 4.0 / 5.9 | 27.7 / 41.2 |
| `list_functions` | 4.4 / 7.3 | 34.3 / 48.1 |
| `list_strings` (22,632 characters) | 48.1 / 51.1 | 91.2 / 108.8 |
| `decompile_function_by_address` | 259.8 / 288.0 | 286.8 / 314.2 |
| `get_xrefs_to` | 3.6 / 6.0 | 31.3 / 42.3 |

The time a person needs to answer a confirmation is not in these numbers.

## Failures seen

- **A second CodeBrowser window has no backend.** Opening the second program from the project window started a second
  CodeBrowser. Its plugin logged `Could not start the GhidraMCP backend on 127.0.0.1:8080 ... Address already in use`,
  and the bridge went on answering for the first program, with no hint to the MCP client. `get_program_info` shows
  which program is served. For the carrier, Ghidra was restarted with only that program open.
- **Ghidra not running.** `mast serve` starts and lists all 30 tools; `get_program_info` failed after 0.13 s with the
  bridge's `BACKEND_UNAVAILABLE` text, delivered as enveloped `status=error`.
- **Bad arguments.** An unknown function name, an invalid address and a missing argument came back as enveloped errors.
  Reading an unmapped address is not an error: the bytes are `??`.
- **A failing write asks too.** `rename_function` with an unknown name asked for a confirmation, then failed.
- **First GUI start.** Ghidra's "What's New" help window raised an exception (`view is invalid`) and the project did not
  open; the next start worked. This comes from Ghidra, before GhidraMCP is loaded.
- No timeout occurred.

## Earlier findings, not specific to GhidraMCP

**Slow start of `mast serve` on a loaded host.** On a Mac under load, before the start-path fix, Mast's scan worker
exceeded its 30 s start limit. In one case the rule compile took 73.7 s and `tools/list` 109 s; the MCP client had given
up by then and showed no tools. In a stub session at a load average of about 18 the worker did not come back and all 32
results were marked unscanned (high). Those Mac starts were not repeated. The starts on Kali above include the fix.

**A client with nobody to answer cannot get past the gate.** In an earlier attempt, the lab tools used to reach Kali ran
behind Mast in a Claude Code session with nobody watching. A consequential call after the first untrusted result was
denied; no person had been asked. One denial was observed; that every such call is denied follows from the default
gate's rule. That client also still showed the withheld tool descriptions when they were looked up again. For the run
reported here the lab tools were used without Mast; GhidraMCP itself was behind Mast.

## Untested

- x86-64 hosts, Windows and macOS as Ghidra hosts; Ghidra 12.1.4 and the upstream's release zip.
- GhidraMCP's headless mode (PyGhidra) and its `streamable-http` transport.
- Starting the bridge with `uvx`, as the upstream's README shows; the example policy does not use it.
- Quarantine mode, carriers with other channels than a string literal, large programs, and timeouts of the decompiler.
- A real agent or a person answering the confirmations.
