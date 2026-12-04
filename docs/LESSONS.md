# Lessons from December 2026

One entry per lesson: what happened, the rule, where to look. Commit ids are in this repository.

## Clients may show three lines of a question
Claude Code 2.1.336 (terminal, 80 columns) showed the first 3 lines of an elicitation, none holding an argument.
A longer line is cut, not wrapped (seen: a 75-character first line cut at 74 columns with the client's own `…`).
That windows below about 78 columns also cut Mast's current lines is calculated, not tried.
**Rule:** what the human must see goes on those lines; check a UI claim in the real client, not only in a test.
**Where:** `_question_line` in `mast/gateway/core.py`; `docs/INTEGRATIONS.md` "Which clients show the question";
`docs/POLICY.md` "Confirmation message"; `tests/gateway/test_gw_facts_v2.py` (`-k confirm`); `19ff15a`.

## An answer can arrive without a person
A client without form elicitation is denied at once; some IDE surfaces are reported (untested) to decline unasked.
**Rule:** say how the question ended and stay fail-closed; timing only chooses the words, never allows.
In a worker session nobody can approve, so a gated lab run needs a plan first.
**Where:** `TOO_FAST_MS` and the outcome words in `mast/gateway/core.py`; `tests/gateway/test_gw_deny_reason.py`.

## Start-up work must not block the client
On a loaded host the rule compile outlasted what clients wait for `tools/list` (no tools in the session) and the
then 30 s worker start limit (all metadata reported unscanned).
**Rule:** compiling rules and starting the scan worker do not count against per-call caps and do not block
`tools/list`: list with unscanned text withheld, send `list_changed` later, forward no call before the scanners
are ready or given up.
**Where:** `METADATA_GRACE` in `mast/gateway/server.py`, `WORKER_START_TIMEOUT` in `mast/gateway/indicators_hook.py`;
`tests/gateway/test_gw_liveness.py`, `test_gw_slow_start.py`; `5cea68d`.

## Protocol 2026-07-28 is a second path
It has no server-to-client requests: the question is an `input_required` result and a retry, and `list_changed`
goes only to a `subscriptions/listen` stream.
**Rule:** test both paths for every gate or audit change.
**Where:** `mast/gateway/compat.py`; `PATHS` in `tests/gateway/test_gw_deny_reason.py`,
`tests/gateway/test_gw_input_required.py`, `test_gw_slow_start.py` (these cases need mcp 2.x).

## Pin every field that reaches the model
Pins left out title, outputSchema and annotations, so an upstream could change them after approval with no event.
**Rule:** a field that is re-exposed or decides something is pinned; adding one needs a migration of older pins.
**Where:** `PIN_FIELDS` / `V1_FIELDS` in `mast/gateway/pins.py`; `tests/gateway/test_gw_pinning.py`
(`-k "exposed_fields or v1_migration"`); `5cea68d`.

## Show what is forwarded
The question showed `Infinity` while the upstream received `null` (the SDK sends NaN and Infinity as null).
**Rule:** what is shown is what is forwarded; refuse arguments that cannot be both.
**Where:** `_has_non_finite` in `mast/gateway/core.py`; `test_non_finite_numbers_are_refused_before_the_gate`
in `tests/gateway/test_gw_facts_v2.py`; `19ff15a`.

## Escape by Unicode category
Piles of combining marks can be drawn over Mast's lines; they come from any script, not a few blocks.
**Rule:** select by category (here Mn and Me, three or more in a row), not by a list of blocks.
**Where:** `_mark_class` in `mast/gateway/core.py`; `test_gw_facts_v2.py` (`-k marks`); `19ff15a`.

## Published numbers go stale
The held-out gateway count was published as 44 caught / 36 pass of 80, measured on `e6a0d79` (2026-11-26).
`bb902e5` (same day) changed the measured path without a re-run; it gives 45 / 35.
**Rule:** re-measure in the change that touches the path; date, commit and conditions stand beside each number.
**Where:** `docs/research/semantic-integration.md` "Held-out wording" (re-verified 2026-12-04); `23de640`.

## Claims follow data
The steering pilot saw 0 of 60 injected runs steered (direct mode, Mast not run): inconclusive.
**Rule:** no steering reduction is claimed. Compare design options by experiment before building: alternative gate
designs saved 3.6-7.6 % of the questions and let injected calls through, so they were rejected (replayed on recorded
bench sessions, December 2026; that comparison is a run note, its data is not in this repository).
**Where:** `docs/research/steering-pilot.md`; `23de640`.

## A faster security check must give identical results
Two speed-ups of the scanners (start-up, semantic joins) were accepted on findings equal to the old code's.
**Rule:** compare old and new on generated input, also with a check the author did not write; the tests must fail
on a deliberately broken shortcut (mutant).
**Where:** `docs/research/scanner-start.md`, `semantic-joins.md`; `test_ind_scanner_start.py`, `test_sem_joins.py`.

## A search with memory runs once per call
Between releases, a call was searched twice, which pushed a canary's first half out of the cross-call tail.
**Rule:** a canary or pattern split over two calls needs session state: feed it exactly once per call, and keep the
earlier calls' tail when changing how often or where the search runs.
**Where:** `Gateway.call` in `mast/gateway/core.py`, `find_canary` in `tripwire.py`; `test_gw_tripwire.py` (`-k split`).

## Work per call must not grow with the session
The taint store was rewritten whole after each result: 17 ms CPU per call early in 1200 results, 107 ms late.
**Rule:** append what is new; measure the last calls of a long session, not only the first.
**Where:** `TaintLog` in `mast/taint/store.py`; `docs/research/long-sessions.md`.

## A time cap charges only its own work
The scan cap counted the wait in the queue, so parallel results were reported unscanned.
**Rule:** charge a result only for its own work; what is not charged (the wait, worker starts) needs its own bound
(with no bound on restarts, items that each crashed a stub scanner caused 24 worker starts).
**Where:** `ScanBudget` in `mast/gateway/indicators_hook.py`; `tests/gateway/test_gw_scan_queue.py`.

## Limits fail closed and say so
**Rule:** check size before any work, refuse with the reason, and document what goes unsearched (a canary in a
refused call may not trip); a limit never exempts a honeytool call, which trips whatever its size.
**Where:** `Gateway.call` in `mast/gateway/core.py`; `docs/TRIPWIRES.md` "What is not searched";
`tests/gateway/test_gw_argument_limit.py`.

## Tests on a loaded host
**Rule:** set `MAST_TEST_TIME_SCALE=5`; run the same test on the base commit before calling a timeout a regression.
The knob only lengthens deadlines that pass through `scaled`.
**Where:** `tests/timescale.py`, `tests/test_timescale.py`.
