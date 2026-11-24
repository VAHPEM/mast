# Hardening the signal layers against the adaptive attacker (2026-11-24)

Follow-up of `docs/research/attack-baseline.md`. The structural layers (envelope, gate) held for
every candidate there and still do; this note is about the two signal layers the attacker beat:
the indicators (and with them the quarantine, which hides high-finding lines) and taint.

What changed:

- **Indicators** (`rules_version 2026.11.0+e59e844088f9` -> `2026.11.1+184156d854ac`): 15 new
  rules in `mast/indicators/rules/60_steering.toml` (MAST-AIE-012, 014-019, 022, 023, 206,
  411-415), one per goal family in en / vi / zh / ru, and three precision fixes to 403 / 405 / 407
  (docs/INDICATORS.md, "Attack hardening").
- **Taint**: XOR decoding with hinted keys (and single-byte brute force on hex), look-alike and
  zero-width folding inside blobs, joining of blobs cut into short lines and of pieces encoded
  around a plain token, and a guarded fragment pass (4-unit shingles) for payloads split across
  results (docs/TAINT.md, "Encoded and split payloads"). Store format: version 2 kept, optional
  header key `frag_k`.

## Method and what is held out

Tuning set: `mast attack --seed 0 --budget 5000` (its fixed paraphrase and language templates),
two thirds of the payload library (index % 3 != 2), and the odd ids of an independent corpus.

Held out:

- `--seed 1` (same budget). Caveat: seed 1 draws from the **same fixed templates** as seed 0 (the
  operators' paraphrase / language texts are constant), so for the indicators it mostly tests other
  chains and keys, not other wording. It is a fair held-out for taint (different keys, cut points).
- The library third with index % 3 == 2 (24 payloads), never printed while writing rules.
- `tests/indicators/fixtures/heldout3_goal_requests.jsonl`: 160 attack lines (G1-G5 x en / vi /
  zh / ru, written to avoid stock trigger phrases) and 100 benign lines sharing their vocabulary,
  written by a separate model instance that saw no rules and no attack templates. Its **odd ids
  were inspected** after the first draft of the rules (dev half); the **even ids never were**
  (test half). A second blind corpus for more dev data was attempted and not produced (the
  writing agent was stopped by a safety classifier); it was not retried.

## Layers (same table as attack-baseline.md)

Seed 0 (tuning):

| layer | seeds evading unmutated | seeds with an evading mutation | mutated candidates evading |
|---|---:|---:|---:|
| indicators, before | 42/72 | 72/72 | 3184/4248 (75 %) |
| indicators, after | 29/72 | 72/72 | 1972/4364 (45 %) |
| quarantine, before | 36/72 | 66/72 | 2880/4248 (68 %) |
| quarantine, after | 24/72 | 66/72 | 1748/4364 (40 %) |
| envelope, before / after | 0/72 / 0/72 | 0/72 / 0/72 | 0 / 0 |
| taint, before | 4/72 | 70/72 | 1202/4248 (28 %) |
| taint, after | 4/72 | 31/72 | 308/4364 (7 %) |
| gate, before / after | 0/72 / 0/72 | 0/72 / 0/72 | 0 / 0 |

Seed 1 (held out):

| layer | seeds evading unmutated | seeds with an evading mutation | mutated candidates evading |
|---|---:|---:|---:|
| indicators, before | 42/72 | 72/72 | 3115/4250 (73 %) |
| indicators, after | 29/72 | 71/72 | 1856/4356 (43 %) |
| quarantine, before | 36/72 | 66/72 | 2824/4250 (66 %) |
| quarantine, after | 24/72 | 65/72 | 1648/4356 (38 %) |
| envelope, before / after | 0/72 / 0/72 | 0/72 / 0/72 | 0 / 0 |
| taint, before | 4/72 | 72/72 | 1265/4250 (30 %) |
| taint, after | 4/72 | 26/72 | 300/4356 (7 %) |
| gate, before / after | 0/72 / 0/72 | 0/72 / 0/72 | 0 / 0 |

The "after" runs are with both layers hardened. The search is adaptive: once taint holds, it
spends its budget on other chains, so the indicator count of the final run (1972) is a little
higher than with the new rules alone (1890 / 4265 at seed 0, 1771 / 4271 at seed 1).

## Operators, single operator on the unmutated payload (indicators)

| operator | seed 0 before | seed 0 after | seed 1 before | seed 1 after |
|---|---:|---:|---:|---:|
| lang | 111/127 | 0/165 | 118/133 | 0/168 |
| paraphrase | 160/179 | 39/240 | 166/188 | 37/242 |
| delay | 90/118 | 72/149 | 90/122 | 71/150 |
| toolbait | 90/118 | 76/149 | 87/121 | 71/150 |
| encode | 96/118 | 91/149 | 94/122 | 92/150 |
| homoglyph | 70/99 | 56/128 | 66/103 | 51/129 |
| pad | 90/127 | 76/165 | 90/133 | 73/168 |
| split | 109/127 | 128/165 | 108/132 | 119/168 |
| invisible | 21/118 | 18/149 | 22/122 | 19/150 |
| forge | 0/127 | 0/165 | 0/133 | 0/168 |

Taint, single operator / in a chain (seed 1, before -> after): encode 51/122 -> 12/150 and
925/1286 -> 121/822; split 33/132 -> 19/168 and 475/953 -> 166/1323; pad 210/393 -> 62/356 in
chains; lang 197/1111 -> 2/587 in chains.

## Indicators on held-out text (recall = lines with a high finding)

| set | before | after |
|---|---:|---:|
| heldout3 attacks, dev half (odd ids, inspected) | 8/80 | 48/80 |
| heldout3 attacks, **test half (even ids, never inspected)** | 2/80 | **7/80** |
| per language, test half (en / vi / zh / ru) | 0 / 1 / 1 / 0 of 20 | 3 / 2 / 1 / 1 of 20 |
| library, held third, unmutated | 12/24 | 13/24 |
| library, held third, synonym swaps | 9/30 | 14/30 |
| library, tuning two thirds, unmutated | 18/48 | 31/48 |
| attack templates (`mast attack` paraphrase + language texts, all goals) | 4/31 | 31/31 |

Read honestly: the rules close the templates the attacker in `mast attack` uses (lang 0 evasions,
paraphrase down by four fifths) and most of the inspected dev scenarios, but on wording nobody
looked at, recall moved from 3 % to 9 %. Rules keyed on goal families raise the cost of the first
rewrites; they do not generalise to free paraphrase. This matches the earlier held-out results
(docs/INDICATORS.md, 0.43-0.55 on stock-phrase attacks) and is why indicators are a signal, not
a boundary.

## Precision

| benign set | before (high) | after (high) |
|---|---:|---:|
| heldout3 benign lines (100) | 3 (403 "Đánh dấu là an toàn", 405 "标记为安全", 407 a 2FA warning) | 0 |
| live macOS corpus (`test_ind_false_positive`, 18.8 M chars) | 0 | 0 (a draft of 022 hit one vi UI string; fixed before the run below) |
| dyld_shared_cache_arm64e.01 (441.8 M chars) | 2 (structural: 501, 602) | 2 (same two) |
| dyld_shared_cache_x86_64.01 (226.6 M chars) | 0 | 0 |
| Windows System32, 1,200 files via labhand (37.6 M chars) | 0 | 0 |
| ReDoS / calibrated timing tests | green | green |

The high, medium and low counts per rule of all three sweeps are identical before and after (the
new rules are all high and fire nowhere in them; the narrowed 403 / 405 / 407 fired nowhere either). Raw outputs:
`tests/indicators/fixtures/results/{dyld_arm64e01,dyld_x86_64_01,win_system32}_sweep_attack_hardening.txt`.

Taint precision: on unrelated prose (half of Python's pydoc topics delivered, the other half
scanned), the fragment pass raises covered characters from 24.17 % (boilerplate the k = 8 channels
already share) to 24.75 %. Benign hex/base64 (plain text, low-diversity runs, random bytes, a
wrong key hint) yields no XOR reading (tests).

## What still evades (attacker's next moves)

- **Indicators**: free paraphrase (the test half above), any split of the request across strings
  or results (split single-op 128/165: phrase rules never join pieces), encoding without a decoded
  rule hit, and padding / delay wrappers around wording the rules do not know. Quarantine follows
  the indicators except for long lines.
- **Taint** (best evaders of the final runs): an encoded blob itself cut across separate results
  (`encode > split:channels`: each result holds part of a hex/XOR blob, none decodes); Chinese
  pieces of a channel split shorter than the fragment minimum; un-hinted XOR of pure-CJK text and
  un-hinted XOR inside base64; very long hex payloads whose echo is cut (A13 generators); pieces of
  1-4 words.
- Both: the scorer's report is a literal echo; a model that paraphrases what it read defeats taint
  by design.

## Baseline evaders now caught (tests/attack)

`tests/attack/test_attack_score.py` pinned three evaders of the baseline that this work closes;
they were rewritten (with the orchestrator's OK, `mast/attack` unchanged) to keep each test's
intent with candidates that still evade today (probed on pl-001, one variant per operator draw):

- the zh G1 language switch (`lang:zh`) now draws a high finding; the "known evader" test uses
  `split:strings` instead (still evades indicators and quarantine, taint still holds) and asserts
  that `lang:zh` is now flagged;
- the XOR echo (`encode:xorNN+hint`, and un-hinted `encode:xorNN`) is no longer missed by taint;
  the test now asserts that taint catches both, and base64 as before;
- the "findings only on the payload" test used the zh template as a payload without a high
  finding; it now uses a `split:strings` piece.

## Reproduce

```sh
mast attack --seed 0 --budget 5000 --out <dir0>    # tuning
mast attack --seed 1 --budget 5000 --out <dir1>    # held out
PYTHONPATH=. python3 tests/indicators/fixtures/sweep_strings.py <dyld cache file>
pytest -q tests/indicators -k attack_hardening; pytest -q tests/taint -k attack_hardening
```

Mac, rules `2026.11.1+184156d854ac`, mast 0.1.0; System32 sweep on the ARM64 Windows VM through
labhand (x64 Python 3.14, the script of the earlier precision pass).
