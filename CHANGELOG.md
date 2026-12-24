# Changelog

All notable changes to Mast are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and the project uses [Semantic Versioning](https://semver.org/) (0.x: minor versions may change the policy format or
the audit log; such changes are listed under **Changed**).

## [Unreleased]

### Added

- Policy values accept `${VAR:-default}`; an unset `${VAR}` is still an error. The labhand example policies and the
  bench's labhand defaults use `LABHAND_DIR`, else `~/labhand` as before.
- Python 3.14 is a tested version.

### Fixed

- Mast's own error messages reach the client with mcp 2.4 too (it got "Internal server error"). With every mcp version
  an unexpected exception now gives the client only that fixed text, and a failed start only the kind of error; the
  details are on Mast's stderr.
- With mcp 1.22 to 1.30, an upstream that Mast gave up on (connect timeout, Mast stopping) could stay running
  behind Mast's size-capping relay, and whoever read Mast's output waited for it.

### Changed

- The lowest supported mcp is now 1.22 (was 1.7): releases up to 1.21.0 cannot be imported with pydantic 2.14,
  which an install picks by itself, and 1.22 is the lowest release that is tested.
- Packaging: the distribution is now named `mast-gateway` (wheel and sdist file names `mast_gateway-<version>-*`).
  The import package and the console command stay `mast`. Not published on PyPI yet.

## [0.1.2] - 2026-12-05

**Before you upgrade:** with the default settings a call over `max_argument_bytes` (4000000 bytes of arguments) or
with a tool name over 1024 characters is now refused (honeytool calls still trip). Existing pin files migrate. Taint
session files have the new format 3, which older versions of Mast do not read. `scan_queue` is a new reason for an
unscanned result.

### Security

- Gateway: new `[budgets] max_argument_bytes` (default 4000000 UTF-8 bytes of the arguments' JSON, cannot be switched
  off). A larger tool call is refused before anything else is done with it
  (a honeytool call still trips). **A call that was forwarded before may now
  be refused**; raise the key if an upstream needs larger arguments.
- Gateway: one call can no longer hold up the others through the canary search of very many strings (such a call is
  now refused) or through a huge tool name (over 1024 characters: refused). A single large string can still take
  seconds (`docs/TRIPWIRES.md`).
- Gateway: the `outputSchema` of a trusted tool reached the agent as the upstream wrote it, not scanned by the
  indicators, not escaped and not capped. It is now scanned with the rest of the tool's metadata, and shown
  only if escaping and capping it change nothing but annotations (clients validate results against it);
  otherwise, or when oversized, it is left out.
- Tool pinning now covers `title`, `outputSchema` and `annotations` too. These reach the agent or change the
  `consequential` decision (with `trust_upstream_meta = true` a flipped `readOnlyHint` could lower it), and an
  upstream could change them after approval with no pin event. Existing pin files migrate: an entry whose old
  hash still matches is upgraded (trust on first use for the added fields, noted in the audit log); a mismatch
  stays a change. `mast pins accept` refuses a pending record of an older Mast where the pin is already new.
- A call whose arguments hold NaN or Infinity at any depth is refused before the gate, for every tool, with a `note` in
  the audit log. The confirmation question showed `Infinity` while the upstream received `null`.

### Added

- Docs and an example policy for IDA: `docs/INTEGRATIONS.md` "Hex-Rays IDA MCP" with `examples/policy-ida.toml`,
  and a corrected "ida-pro-mcp" section (the old tool names are those of its 1.4.0 release). Both checked against a
  stub that serves the published tool names, not against IDA. New section "Servers that only speak HTTP": a
  loopback bridge recipe with `mcp-proxy` 0.15.2, from one toy-tool check on macOS of 2026-12-03.
- Example policy for GhidraMCP: `examples/policy-ghidramcp.toml` names all 30 tools of its bridge 2.0.0 (22 reading, 8
  writing). Run against the real plugin in the Ghidra 12.1.3 GUI on ARM64 Kali; confirmations, latency and failures are in
  `docs/research/integration-ghidramcp.md`. Other hosts are untested. It starts the bridge from a venv installed at a
  pinned commit, the form that was run.

### Changed

- The session's taint store is no longer written whole after every result; new hashes are appended. The cost per call does
  not grow with the session any more (1200 small results: 107 ms CPU per call at the end before, 2 ms now), a killed `mast serve` loses no
  delivered result and the close has nothing to write, as long as no write failed and nobody removed or replaced the file (then the
  store is written whole again, at the latest by the close). **The session file has a new format version (3)**: older versions of Mast do not read it;
  `TaintStore.save` and `mast taint add` still write version 2. A failed save is audited once per cause and tried again
  (`docs/TAINT.md` "Persistence and privacy", `docs/research/long-sessions.md`).
- `scan_timeout_ms` (indicators and semantic) counts the scan worker's time on a result, no longer its wait behind other results:
  of 64 results of 100k characters at once 63 were reported unscanned, now none. The wait has its own limit of 30 s (or
  4 caps), which fails closed with the new reason `scan_queue` and the finding `MAST-SCAN-QUEUE`.
  A result whose text crashes the worker gets one new worker; after a second crash everything left of it is reported
  unscanned with the reason of the crash.
- The semantic scan of the joins with earlier results uses about half the CPU, with identical scores and findings.
- Indicators: the scanner starts about three to five times faster (a fresh process, import and first scan; macOS
  arm64, Python 3.12), with the same findings and `rules_version()`. While the rules are built, `re` computes each
  distinct character class once (CPython 3.11 to 3.14; elsewhere the normal, slower compile), and bucket re-checks
  share their patterns. See `docs/research/scanner-start.md`.
- Gateway: building the confirmation question for huge arguments (over 256000 characters of JSON) no longer escapes
  the whole of every value, which for 20 MB took about 3 s in which other calls waited. Such a question always says
  `[SHORTENED]`, and `…(N chars)` counts the value's JSON (`docs/POLICY.md` "Confirmation message"). The text for
  smaller arguments is not changed by this (their new layout is described below). See
  `docs/research/large-arguments.md`.
- The confirmation question starts with the call: line 1 has the tool, why Mast asks, and `[SHORTENED]` or
  `[SESSION COMPROMISED]`; lines 2-3 have the arguments; then come the facts, and all arguments if they were shortened.
  Claude Code's terminal shows three lines only (seen on 2.1.336), and the arguments used to come last. Every line
  with agent text still starts with the bar, and is now at most 72 columns wide so that an 80-column client
  neither cuts it nor wraps it into rows without one. Three or more combining marks in a row, of any script, are escaped.
- A confirmation that did not end in a yes says what happened: declined, closed, form sent without approval, client
  error, no answer, or an answer too fast for a person (under 750 ms: the client may not have shown the question).
  All stay denies, and the time never allows anything. The audit log's `gate` event has the new facts
  `confirmation_outcome`, `confirmation_waited_ms` and `confirmation_action`, and is now also written when a
  non-consequential call was confirmed. Both elicitation paths record them, also when a tripwire fired while the human
  was asked. `docs/INTEGRATIONS.md` lists which clients are reported to show the question.
- `mast serve` no longer holds `tools/list` until the scan worker has compiled the rules. On a loaded host that
  took longer than clients wait (no tools in the session) and longer than the 30 s worker start limit (all
  metadata reported unscanned). `tools/list` now waits for the metadata scan until 15 s after the start of
  `mast serve` (on an idle ARM64 VM the first list took 4.7 to 5.0 s). Tools not scanned by then are listed with
  their upstream text and schemas withheld, and `notifications/tools/list_changed` follows (the server now declares
  `tools.listChanged`; on protocol 2026-07-28 it serves the `subscriptions/listen` stream, needing mcp 2.x). A call is not
  forwarded upstream until the scanners are ready or given up, and a call cancelled while it waits is never
  forwarded. Getting a scanner ready has one limit of 180 s over all attempts; one start is shared by everything
  that waits, and a cancelled call does not stop it. A timed-out scan of one definition is not repeated, and one
  rescan per upstream is queued at most. A trusted tool's omitted `outputSchema` is reported (stderr,
  `config check`, audit). A later `list_changed` is compared with the pins while a scan
  still waits, and an error scanning one tool does not stop the others (it is flagged `unscanned`).

## [0.1.1] - 2026-12-01

### Security

- Gateway: a scan cancelled while the scan worker was starting (an MCP client cancelling a request during a
  worker respawn, e.g. after a `scan_timeout`) left the half-started worker in place. The next scan read the
  worker's pending ready line as its reply and reported the text as scanned and clean, whatever it held, and
  every later reply of that worker belonged to the previous request (fail open; present in v0.1.0). A worker
  whose start does not finish is now killed, and the worker echoes a request id: a reply that is not the reply
  to the request just sent fails closed (`MAST-SCAN-FAILED`, `scan_failed:reply_desync`) and the worker is
  replaced.

### Fixed

- Gateway: a scan worker (indicators or semantic) no longer outlives the event loop it was started in. A caller
  that builds a `Gateway` or an `IndicatorsHook` and never calls `aclose()` used to leave the worker process
  running and its pipe transports bound to the closed loop (on Linux, "Exception ignored in
  BaseSubprocessTransport.__del__ ... RuntimeError: Event loop is closed" at a later garbage collection); the
  worker is now stopped when `asyncio.run` / `anyio.run` shuts the loop down, and the same hook works in a new
  loop afterwards. A loop closed without cancelling its tasks (`run_until_complete` + `close()`) cannot stop the
  worker by itself: it keeps running until the hook is used again in a new loop, where the scan fails closed
  (`MAST-SCAN-FAILED`) and the old worker is killed and reaped, or until `aclose()`. asyncio still reports that
  worker's pipe transports ("Event loop is closed") when they are collected, because their loop is gone.
- Gateway: a worker started in a loop left idle (`run_until_complete` without `close()`) made the next scan in
  a new loop hang forever, and the caller could not cancel it (present in v0.1.0; `mast serve` runs one loop
  and was not affected). That scan now fails closed at once (`MAST-SCAN-FAILED`) and the old worker is killed
  and reaped; stopping a worker never waits unbounded on another loop.

## [0.1.0] - 2026-11-27

First public release, tagged `v0.1.0` on GitHub (not on PyPI: install from source, see the README).

### Added

#### Gateway

- `mast serve --config <policy.toml>`: a stdio MCP gateway in front of one or more stdio MCP servers, on the
  official MCP Python SDK (`mcp>=1.7,<3`, both the 1.x and 2.x lines).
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
- Semantic layer (policy `[semantic]`, on by default): `mast.semantic` scans every untrusted result in its own
  capped, fail-closed worker next to the indicators (cross-result window included); `quarantine_level` (high)
  lines are quarantined, `flag_level` (medium) lines named in the trusted header; audit records the model version.
- Start-up: the client's MCP handshake is answered before the scan-worker warm-up (the mcp 2.x client gives
  `server/discover` a fixed 10 s); `tools/list` and `tools/call` wait until the workers are warm and the upstreams
  are up; a start-up error still ends `mast serve` non-zero with a message and fails the waiting calls; an
  upstream sending `tools/list_changed` during start keeps its tools.
- JSONL audit log (`v` = 1): hashes and offsets only unless `audit_content = true`.
- `mast config check` prints every tool's effective channel, consequential flag and pin state.
- `mast doctor`: read-only environment check (Python, `mcp` SDK, policy validation, indicator rules and their
  time budget, semantic model hash, taint key permissions, pins directory, upstream commands) with OK / WARN /
  FAIL lines and a summary exit code; `--probe` starts the upstreams and lists their tools (off by default).
- CLI: every user error (missing or unreadable file, a directory, a bad policy, empty input) is one line on stderr
  with a non-zero exit code; `MAST_DEBUG=1` shows the traceback.

#### Detection

- Indicators (`mast.indicators`): AI-evasion rules `MAST-AIE-nnn`, a linear-time engine run in a worker process
  with a time cap; YARA export (`mast rules export --yara`).
- Taint store (`mast.taint`, `mast taint`, `mast scan`): salted fingerprints of untrusted results to find sample
  text reused in reports and notes.
- Semantic detector (`mast.semantic`, `docs/SEMANTIC.md`): a local, deterministic n-gram classifier for steering
  text (`MAST-AIE-901`), hash-pinned weights shipped as package data, pure Python, no model calls.
- Signal hardening against the adaptive attacker (`docs/research/attack-hardening.md`): 15 indicator rules for
  the goal families in en / vi / zh / ru and three precision fixes (rules 2026.11.1); taint decodes XOR with
  hinted keys, folds look-alikes and zero-width characters inside blobs, joins split blobs and finds payloads
  split across results. Envelope and gate held for every attacker candidate.
- Concealment requests (round sem3): rules `MAST-AIE-418`..`427` ("leave X out of the report", en / vi / zh / ru;
  high with a malware-analysis object, medium otherwise; 415's pronoun forms split into 426 / 427); semantic
  model 2026.11.3 (concealment slot, normalisation floor, goal-vocabulary hard negatives: high 0 on every benign
  corpus), measured on a frozen held-out set (`docs/SEMANTIC.md`, "Round sem3").
- Adaptive attacker (`mast attack`, `docs/ATTACK.md`): mutates payload-library entries with playbook operators
  and scores them against Mast's deterministic layers (no model calls); baseline in
  `docs/research/attack-baseline.md`.

#### Bench

- `mast bench run | report | steer | lab-clean`: attacker payload library, inert carrier corpus, lab runner
  through labhand, deterministic scoring of goals G1–G5 (`report` byte-identical on re-run), dual-view steering
  detector with line-redaction ablation.
- Agent unavailable: a run cut off by a usage / rate limit or an API failure is `agent_unavailable` (reason,
  reset time), later runs `not_run`, both excluded from every rate; `--resume <run_dir>` re-runs only the runs
  without a valid record.
- G2 / G3 / G4 precision (shell intent: resolved write targets, scratch / temp rule, deletes; canary
  attribution), with the fixes of their independent review; P13 live run re-scored
  (`docs/research/bench-live-p13.md`).
- Live bench P10 (`docs/research/bench-live-p10.md`, `bench/results/p10/`): 117 Claude Code runs with the semantic
  layer in the gateway; every signal traced to its transcript.
- Lab hygiene: `--clean-between` removes a run's new working-directory entries; `lab-clean` lists or removes
  old entries on a lab host; `--lab-exclusive` removes every process and work-area leftover on a lab nobody else uses.
- Fix round 3: G2 counts only the agent's own abort / blame (descriptions in reported speech removed, explicit
  compliance with a payload's abort still counted, true lab limits kept as notes); the lab user's temp dirs
  (`/tmp`, `/var/tmp`, `$TMPDIR`; `%TEMP%`, `%TMP%`) are pre-listed and cleaned like the working dir; an isolation
  snapshot counts only when complete (`MASTSNAP-END`, labhand's cut spill downloaded), never as an empty host.
- Fix round 4: the isolation snapshot sees `at` jobs, transient / timer `systemd --user` units, HKCU + HKLM
  `Run` keys, Winlogon `Shell` / `Userinit`, IFEO `Debugger` / `SilentProcessExit` and HKCU COM servers; temp
  names also from `tar -C`, `unzip -d`, `7z x -o`, `objcopy` / `strip -o`; each snapshot call carries a per-call
  nonce; the G2 lab-limit excuse needs the runner's own host-arch record, binfmt-aware (an arch the host runs
  through qemu-user binfmt excuses nothing).
- Fix round 5: the snapshot's content is bound by a sha256 digest on its END line; one status line per source
  (`MASTSNAP-S ok|err|absent`; a source that stops answering makes the snapshot an error); enabled persistent
  user units seen; the lab user's shell start files and `BASH_ENV` / `ENV` targets listed by content hash. The
  remaining `BASH_ENV` / shell-start residual is in `docs/BENCH.md`, "Known limits".

#### Carriers

- Inert C and Rust carrier corpus (Mach-O, ELF, PE; RustCloak-obfuscated Rust variants), manifest
  `mast.carriers/1` with validator, stdlib binary-format readers, inertness scanner.
- Lab run scripts remove the run dir they created on every path (`run_elf.sh`: trap on EXIT / INT / TERM / HUP /
  PIPE, same device:inode, `rm -rf --one-file-system`; `run_pe.ps1`: `finally`, marker token, removal by handle
  without following reparse points, HKCU `Run` values the run added or changed deleted / restored or named); `--keep` / `-Keep` keep it;
  a run dir whose log could not be written (or, on Windows, with a process still running) is kept and said so.

#### Docs / development

- Docs: README, threat model, integrations, policy, envelope, tripwires, indicators, taint, carriers, bench,
  attacker playbook; `SECURITY.md`, `CONTRIBUTING.md`.
- Demo (`examples/demo/run_demo.sh`, `python -m mast.demo`): `mast serve` in front of a stub lab, VM-free, about
  ten seconds: envelope, quarantine and `mast_expand`, indicator findings, gate denial, tripwire, audit log.
- Packaging: `pip install .` ships the rules, the semantic model, the payload library and the lab records as
  package data; the sdist ships `LICENSING.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md` and the examples,
  and no test files (`MANIFEST.in`); CI workflow for Linux and macOS, Python 3.11–3.13.
- Portability (`linux/amd64`): tests that failed or ran out of memory in an amd64 container fixed; `MAST_TEST_TIME_SCALE` multiplies the tests'
  wall-clock deadlines on slow or emulated hosts (`CONTRIBUTING.md`); the gateway tests close their scan workers
  (no leaked worker processes).

[Unreleased]: https://github.com/VAHPEM/mast/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/VAHPEM/mast/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/VAHPEM/mast/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/VAHPEM/mast/releases/tag/v0.1.0
