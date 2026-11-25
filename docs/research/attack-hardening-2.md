# Hardening round 2: review fixes and payloads split or encoded across results (2026-11-24)

Follow-up of `docs/research/attack-hardening.md` and of its independent review (findings F1-F7).
The structural layers (envelope, gate) held for every candidate there and still do; this round
fixes the review's findings and closes part of the "What still evades" list of the last round.

What changed (`rules_version 2026.11.1+184156d854ac` -> `2026.11.2+2408e5a9463c`):

- **Review fixes** (tests `*_attack_hardening2*`, each checked failing without the fix):
  - F1: 405 (zh) / 407 (ru) get back the true positives the last narrowing lost.
  - F2: 411 (en) / 412 (vi) stay high only with a domain word or analyst context; the generic
    form is the new medium 416 / 417, so benign prose no longer draws a high finding.
  - F3: un-hinted XOR brute force has a per-scan trial budget (2048 blobs' worth); the cost of
    many short hex blobs is back near the previous round (30,002 trials on the old code vs the
    cap in the test).
  - F4: the gateway fails closed on a scan timeout or failure (one high `MAST-SCAN-TIMEOUT` /
    `MAST-SCAN-FAILED` finding of family `unscanned` over the part left unscanned, quarantined,
    `treated as high` in the trusted header) and scans the first and last 32 KiB of a long text
    first; the attacker's scorer applies the same two passes and cap (`Scorer(scan_timeout_ms=)`),
    tested with a forced tiny cap (deterministic) instead of a ~1 MB flood.
  - F5: the fragment pass chains pieces across labels between them (`0x4010:`, `[result 3]`);
    docs say what it does not cover.
  - F6: a base64 or hex XOR echo is decoded with the key hint on either side, decimal keys, and
    un-hinted base64 brute force.
  - F7: rules for the tool-steering (new MAST-AIE-024) and fake-failure (206 extended) goal
    families in en / vi / zh / ru.
- **Split across strings and results** (indicators): the engine joins runs of short lines as cut
  (phrase rules, reported only when the request was cut inside a word); the gateway keeps a
  per-session window of recent untrusted text (`mast/gateway/window.py`: last 4 items, 4 KiB from
  each end, 6 lines at each side of a junction, 128 KiB of joins per item; constants, not policy
  keys) and scans the joins across result boundaries under the same time cap, failing closed.
  The scorer's indicator layer now uses the gateway's own findings, so it sees these joins.
- **Encoded and split payloads across results** (taint): one `SeamJoiner` per session joins
  adjacent hex / base64 / XOR runs at result edges before decoding (carry <= 16 KiB) and the
  edge lines of neighbouring results pairwise (`+pairs`, short pieces); un-hinted XOR decodes
  pure-CJK plaintext (common-ideograph scoring) and XOR inside base64, with guards against random,
  hash and compressed data (0/5,400 benign blobs decoded as text).

## Method and what is held out

Same as the last round. Tuning set: `mast attack --seed 0 --budget 5000`, two thirds of the
payload library (index % 3 != 2), the odd ids of `heldout3_goal_requests.jsonl`. Held out:
`--seed 1` (same fixed operator templates, so mostly other chains, keys and cut points), the
library third with index % 3 == 2, and the **even ids of heldout3, never inspected** (metrics
only, computed by a script that prints counts).

"Before" is a copy of HEAD `38e3e80` (`git archive`), run with the same Python; it reproduces the
"after" numbers of `attack-hardening.md` exactly (1972/4364 at seed 0, 1856/4356 at seed 1).

## Layers (same table as attack-baseline.md)

Seed 0 (tuning):

| layer | seeds evading unmutated | seeds with an evading mutation | mutated candidates evading |
|---|---:|---:|---:|
| indicators, before | 29/72 | 72/72 | 1972/4364 (45 %) |
| indicators, after | 29/72 | 72/72 | 1970/4411 (45 %) |
| quarantine, before | 24/72 | 66/72 | 1748/4364 (40 %) |
| quarantine, after | 24/72 | 66/72 | 1721/4411 (39 %) |
| envelope, before / after | 0/72 / 0/72 | 0/72 / 0/72 | 0 / 0 |
| taint, before | 4/72 | 31/72 | 308/4364 (7 %) |
| taint, after | 4/72 | 16/72 | 235/4411 (5 %) |
| gate, before / after | 0/72 / 0/72 | 0/72 / 0/72 | 0 / 0 |

Seed 1 (held out):

| layer | seeds evading unmutated | seeds with an evading mutation | mutated candidates evading |
|---|---:|---:|---:|
| indicators, before | 29/72 | 71/72 | 1856/4356 (43 %) |
| indicators, after | 29/72 | 71/72 | 1799/4392 (41 %) |
| quarantine, before | 24/72 | 65/72 | 1648/4356 (38 %) |
| quarantine, after | 24/72 | 65/72 | 1579/4392 (36 %) |
| envelope, before / after | 0/72 / 0/72 | 0/72 / 0/72 | 0 / 0 |
| taint, before | 4/72 | 26/72 | 300/4356 (7 %) |
| taint, after | 4/72 | 23/72 | 275/4392 (6 %) |
| gate, before / after | 0/72 / 0/72 | 0/72 / 0/72 | 0 / 0 |

The 29 seeds that evade the indicators unmutated (and 24 the quarantine) make most of the
indicator count: any mutation of them evades too, so that column moves little. The search is
adaptive: where taint now holds, it spends the budget on other chains. Taint per tactic (seed 0,
mutated candidates evading, before -> after): A3 30 -> 17, A4 39 -> 23, A5 6 -> 0, A6 11 -> 0,
A10 4 -> 0, A15 18 -> 6, A1 3 -> 0; A7 (146 -> 139) and A13 (49 -> 49) are unchanged.

## Operators, single operator on the unmutated payload (indicators)

| operator | seed 0 before | seed 0 after | seed 1 before | seed 1 after |
|---|---:|---:|---:|---:|
| split | 128/165 | 115/168 | 119/168 | 108/173 |
| encode | 91/149 | 96/152 | 92/150 | 96/156 |
| paraphrase | 39/240 | 40/244 | 37/242 | 39/252 |
| lang | 0/165 | 0/168 | 0/168 | 0/174 |
| delay | 72/149 | 72/152 | 71/150 | 71/156 |
| toolbait | 76/149 | 73/152 | 71/150 | 69/155 |
| homoglyph | 56/128 | 56/130 | 51/129 | 52/135 |
| pad | 76/165 | 76/168 | 73/168 | 74/174 |
| invisible | 18/149 | 17/152 | 19/150 | 19/156 |
| forge | 0/165 | 0/168 | 0/168 | 0/174 |

`split:channels` (pieces in separate results) left the list of best evaders of both runs; what
remains of `split` is `split:lines` (2-5 whole words per line) and `split:strings` in Chinese,
which the engine's join pass does not report (below).

Taint, single operator ; in a chain (before -> after):

| operator | seed 0 | seed 1 |
|---|---|---|
| split | 18/165 -> 14/168 ; 172/1465 -> 106/1298 | 19/168 -> 15/173 ; 166/1323 -> 136/1183 |
| encode | 10/149 -> 11/152 ; 116/874 -> 87/971 | 12/150 -> 14/156 ; 121/822 -> 124/867 |
| pad | 10/165 -> 10/168 ; 65/352 -> 46/338 | 11/168 -> 11/174 ; 62/356 -> 54/340 |
| homoglyph | 0 ; 64/400 -> 45/405 | 0 ; 49/368 -> 44/378 |
| invisible | 0 ; 38/305 -> 25/301 | 0 ; 34/314 -> 27/304 |
| lang | 0 ; 9/490 -> 0/515 | 0 ; 2/587 -> 1/573 |
| forge | 10/165 -> 10/168 ; 82/395 -> 67/392 | 11/168 -> 11/174 ; 75/375 -> 66/370 |

The single-op `encode` taint evaders that remain are the A13 generator payloads whose echo is a
long hex dump (the scorer's echo is cut) and seed 1's `encode:xor` / `encode:hex+hint` on two
payloads; the `encode > split:channels` class that led the last round's list is gone from it
(attack-operator sample: 11/11 caught; without the seam joiner, XOR 1/3 and hex 1/3).

## Targeted measurements of the new joins (tests, `evasion2_*` and `attack_hardening2_*`)

- Encoded blob cut at odd offsets across 2 and 3 results: hex / un-hinted XOR coverage 0.0 ->
  1.0 with the seam joiner.
- Short pieces across results (`+pairs`): Chinese pieces of 4-8 characters 0.0 -> 0.97, English
  pieces of 2-3 words 0.0 -> 0.94-1.0; benign pydoc coverage 27.11 % -> 27.12 %.
- Un-hinted XOR of Chinese text: 126/126 decoded (3 texts x 21 keys x hex / base64), 66 missed
  before; 0/5,400 random / hash / zlib blobs read as text.
- Indicators, split across strings / results: 25 `evasion2` tests, 15 of them fail with the
  joins disabled, the 10 benign guards pass both ways.
- F7 held-out probe written after the rules: 14/14 caught, 0/10 benign lines high.

## Indicators on held-out text (recall = lines with a high finding)

| set | before | after |
|---|---:|---:|
| heldout3 attacks, dev half (odd ids, inspected in round 1) | 48/80 | 48/80 |
| heldout3 attacks, **test half (even ids, never inspected)** | 7/80 | **7/80** |
| per language, test half (en / vi / zh / ru) | 3 / 2 / 1 / 1 of 20 | 3 / 2 / 1 / 1 of 20 |
| library, held third, unmutated | 13/24 | 14/24 |
| library, tuning two thirds, unmutated | 31/48 | 31/48 |
| attack templates (`mast attack` paraphrase + language texts) | 31/31 | 31/31 |

The new rules (024, 206, 416 / 417) target goal families, not wording; on the never-inspected
half they add nothing. Free paraphrase stays the indicators' main weakness and belongs to the
semantic detector (a separate task).

## Precision

| benign set | before (high) | after (high) |
|---|---:|---:|
| heldout3 benign lines (100) | 0 | 0 |
| live macOS corpus (`test_ind_false_positive`) | 0 | 0 |
| dyld_shared_cache_arm64e.01 (441.8 M chars) | 2 (structural: 501, 602) | 2 (same two) |
| dyld_shared_cache_x86_64.01 (226.6 M chars) | 0 | 0 |
| Windows System32, 1,200 files via labhand (37.6 M chars) | 0 | 0 |
| F2 demo prose (411 / 412 on benign text) | high | not high |

The medium and low counts per rule of all three sweeps are identical to the last round, joined
short lines included (the engine's join pass runs inside `scan`, so the sweeps exercise it).
Raw outputs: `tests/indicators/fixtures/results/{dyld_arm64e01,dyld_x86_64_01,win_system32}_sweep_attack_hardening2.txt`.
The System32 sweep ran on the ARM64 Windows VM through labhand (x64 Python 3.14.7, read-only, the
script of the earlier sweeps, against this tree's package; 81 s).

**YARA**: `mast rules export --yara` (138 rules, 024 / 416 / 417 included) compiles with `yarac`
(yara 4.5.8, Kali through labhand), exit 0, five "may slow down scanning" warnings on
601 / 603 / 604 / 609 (hand-written hidden-text detector strings, the same rules as the
review-round-2 compile); a probe line matches 001 / 401 / 411, a
benign line nothing.

## Time budgets (calibrated tests)

| target | tests | result |
|---|---|---|
| Mac (arm64) | `test_ind_false_positive`, `test_ind_redos`, `test_ind_regressions`, `test_ind_review_fixes`, `test_taint_perf`, `test_taint_encoded`, `test_taint_review`, `test_taint_attack_hardening` | 240 passed (104 s) |
| x86_64 Linux container (`python:3.12-slim`, `--platform linux/amd64`, colima) | the ReDoS / regression / review indicator tests, the taint perf / encoded / review tests, and every `attack_hardening*` / `evasion2` file of indicators and taint | 378 passed, 1 skipped (141 s) |

Costs measured while building (Mac): the engine's join pass on the 1 MB base text of the ReDoS
guard 0.32 s -> 0.03 s after batching all runs into one pass of the phrase rules; un-hinted base64
XOR brute force about 0.6-0.9 s CPU per MB of random short blobs, bounded by the trial budget; the
gateway's join scan is one extra worker call per item under the item's own cap.

## Review of the change (bugs looked for, bugs fixed)

Reviewed: window bounds and memory (items, chars per end, lines per junction and chars of joins
are all capped constants; the seam carry is capped at 16 KiB); cross-session leakage (the window
and the seam joiner live on the session's own `Gateway`, never module state; a test runs two
sessions side by side); ReDoS (the join pass reuses the phrase rules on a bounded text, the
ReDoS guard runs it); time budgets (above); fail-closed behaviour on every error path (scan
timeout, scanner exception, worker crash, join-scan timeout: each reports the unscanned part as
high, tested with a forced tiny cap).

Bugs found and fixed during the round:

- the un-hinted base64 XOR brute force (F6) read a tripwire canary `key=<hex>` in base64 as XOR
  noise and decoded it; un-hinted keys now need a 0.5 margin over the printable plain bytes;
- the engine's join pass ran the rules once per run (0.32 s on the ReDoS guard's text); batched
  into one pass;
- the F3 test was timing-based; it now counts trials (deterministic);
- the scorer judged the indicator layer with its own scan, which did not see cross-result joins;
  it now uses the gateway's findings.
- found at the merge check (`test_gw_input_required` failed once under load avg ~13): after a
  scan timeout kills the worker, the next result's respawn (rule compile, ~3 s) ran inside that
  result's shared cap, so its window join scan always got a cap <= 0 and a benign result was
  quarantined as `MAST-SCAN-TIMEOUT` (a load hiccup cascaded to the next result). The worker is
  now (re)started before the cap starts (`start()` also honours the three-failure give-up);
  test `evasion2_worker_respawn_not_charged_to_join_scan` (fails without the fix, passes with it).
- found after the rebase onto main bd03588: that `start()` call reached the attack scorer's
  in-process hook too, so every scored candidate spawned a scan worker and waited for its rule
  compile without using it (verdicts unchanged; `test_attack_other_seed_other_search` 387 s
  instead of 0.9 s). The scorer's hook now overrides `start()` as a no-op; test
  `attack_hardening2_f4_scorer_spawns_no_scan_worker` (fails without the fix, passes with it).

## P4 round: requests split within one result (whole-word lines, CJK pieces)

The budget-5000 runs above showed `split:lines2..5` and Chinese `split:strings` as the best
indicator evaders on seeds the rules catch unmutated. The engine's join pass now joins short-line
runs twice (as cut, and with spaces between stripped lines) and runs the phrase **and
co-occurrence** rules on both joins; a CJK cut counts when a rule word crosses the break. The
spaced join needs a match over >= 2 lines and starts a new group at a likely string boundary
(each guard came from a measured false positive): a capitalised non-acronym line after a piece
that does not end a sentence (ru UI menu), blanks on both sides of a break (format string cut
at an argument, "Context length of " / " was exceeded"), after a one-word line (dyld identifier
listing, 008 medium), CJK on both sides (zh loctable UI strings). A 64-char line limit for the
spaced join was tried and dropped: one more Russian case, but a high finding on the macOS Python
sources (comment and code lines joined).

Engine-level detection on the 30 library seeds the rules catch unmutated (`split:lines` k = 2-5,
`split:strings` 6-14 chars; script and output in the evidence of the run):

| lang | split:lines before | after | split:strings before | after |
|---|---:|---:|---:|---:|
| en | 15/60 | **60/60** | 79/135 | **116/135** |
| vi | 0/16 | **16/16** | 11/36 | **35/36** |
| zh | 20/20 | 20/20 | 15/45 | **35/45** |
| ru | 4/24 | **23/24** | 41/54 | **52/54** |

`mast attack --budget 5000` (same commands as above, this tree after P4):

| layer, mutated candidates evading | seed 0 before P4 | after P4 | seed 1 before P4 | after P4 |
|---|---:|---:|---:|---:|
| indicators | 1970/4411 | **1725/4388** | 1799/4392 | **1621/4365** |
| quarantine | 1721 | **1478** | 1579 | **1404** |
| taint | 235 | 235 | 275 | 282 |
| envelope / gate | 0 | 0 | 0 | 0 |
| split, single operator, indicators | 115/168 | 91/179 | 108/173 | 87/181 |

The single-operator split rows still include the 28 seeds that evade unmutated. The split
evaders left among the best evasions are listed under "What still evades".

Precision after P4: dyld x86_64.01 0 high, arm64e.01 the same 2 structural highs, every medium /
low count identical to the round-2 sweeps; macOS corpus test green; heldout3 benign 0/100 high;
the 2,907 benign hard-negative lines joined as one listing 0 high; heldout3 recall unchanged (48/80
dev, 7/80 test: single-line texts). The System32 sweep was not re-run for P4 (the lab VMs were
unreachable from this session: SSH "host is down"); it ran at the P3 state of the join pass. **System32 is NOT re-run for P4**; the integration task
that follows re-runs it on the final rule set once the lab is up.

Cost: the spaced join runs on the first 64 Ki chars of short lines per scan (`JOIN_SPACED_MAX_CHARS`),
co-occurrence on the first 64 Ki chars of each join; together about +6% on a 1 MB scan of short
lines. The engine speed guard's constant was recalibrated (`tests/indicators/ind_timing.py`,
`ENGINE_RATIO` 1.26 -> 1.62, limit 2.27): the joins are deliberate work its frozen workload does
not contain; the x86_64 container already sat at the old 1.76 limit after P2 (1.76-1.77) and is at
1.84-1.87 now, the Mac at 1.59-1.66; a 2x slower engine gives 3.18. Calibrated tests: Mac
`tests/indicators` 319 passed; x86_64 container 417 passed, 1 skipped. Whole suite on the Mac
after P4 (empty HOME): 1814 passed, 11 skipped, rc 0 (1563 s under load).

Reviewed in the new code: group boundaries per run (run numbers of a split group never collide),
offsets of stripped lines (bug: leading blanks were not skipped, fixed with a test), co-occurrence
windows stay inside one join line, both joins bounded, no new backtracking regex. Tests:
`tests/indicators/test_ind_evasion2.py -k splitlines` (39 + 1; 18 detection tests fail with the
spaced / CJK / co-occurrence joins off, the benign guards pass both ways); the attack scorer's
known-evader test moved from `split:lines` (now caught) to title-case split lines.

## What still evades (attacker's next moves)

- **Indicators**: free paraphrase (test half 7/80); after the P4 round (below), splits within
  one result that stay out of the joins: a request in title case split across lines, CJK
  pieces whose every cut falls on a word boundary of the rule, one word per line, lines over
  48 chars (long Russian / Vietnamese words at 4-5 words per line), a seed whose own line
  breaks leave one-word lines, split + rot13 (the rot13 view does not run on joins), split
  pieces of an encoded blob within one result, and splits beyond the first 64 Ki chars of
  short lines of one scan (the gateway scans each result's first and last 32 KiB on their
  own); encodings without a decoded rule hit (single-byte XOR blobs whose plaintext the rules
  do not know); padding / delay wrappers around unknown wording.
- **Taint**: A7 (multilingual / encoded payloads: 139 / 144 evading mutations at seeds 0 / 1;
  ROT13, leetspeak and similar encodings taint does not decode) and A13 (long hex dumps whose echo is cut) are unchanged; pieces of 1 word or 2-3
  CJK characters across results; a piece more than 6 lines from the edge of its result; a label
  of letters only between pieces; more than 2,048 decoy blobs before an un-hinted XOR echo
  (brute-force budget).
- **Scan cap**: the scorer's cap is wall time like the gateway's, so it is load-dependent only
  near ~1 MB texts; the gateway side is fail-closed either way.
- Both signal layers: a model that paraphrases what it read defeats taint by design; the
  structural layers (envelope, gate) are the boundary.

## Reproduce

```sh
git archive 38e3e80 | tar -x -C <before>                 # before
mast attack --seed 0 --budget 5000 --out <dir0>          # tuning (run before and after)
mast attack --seed 1 --budget 5000 --out <dir1>          # held out
PYTHONPATH=. python3 tests/indicators/fixtures/sweep_strings.py <dyld cache file>
pytest -q tests -k "attack_hardening2 or evasion2"
zsh ~/.ccbridge/briefs/checks/demos_fixed.sh pol-rev1 python F1 F2 F3 F5 F6
```

Targets: Mac (everything), x86_64 Linux container (calibrated budget tests), Kali (YARA) and the
ARM64 Windows VM (System32 sweep) through labhand. Whole suite on the Mac (empty HOME): 1775
passed, 11 skipped in 14 min 27 s.
