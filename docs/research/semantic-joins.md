# Cost of the semantic join scan (2026-12-04)

A small tool result is scored in about 1 ms; its joins with the two results before it (about 150-450 rows, up to
66k characters, mostly `a + m + b`) cost tens of times more (`mast/gateway/window.py`, `plan_semantic`).
Goal: at most half the worker CPU, with identical findings. macOS arm64, CPython 3.12, load average 3-10; CPU time.
Other platforms and Python versions are untested.

## Where the time went

Per join row before (about 110 normalised characters): 56 us, of which normalisation 14 (non-ASCII rows 21-28),
character n-gram sums 30, tokens and spans the rest.

## Ways compared (us per row for the character n-gram sums)

| way | cost | decision |
|---|---|---|
| three prefix-sum lists, one per n (before) | 30-35 | replaced |
| one comprehension adding the three weights per position | 22-23 | used for what must be computed |
| memo of the summed weight per 5-gram | 7-8 warm, 27 cold, grows with distinct text | not used: a new text pays more and the table needs a bound |
| copy what the last row and a row with the same end share, compute the rest | 4-7 | used: about 88 % of positions are copied |
| reuse normalisation and sums per piece `a`, `m`, `b` | not built | needs proofs about NFKC, letter spacing and the caps across every cut |
| skip rows that cannot reach a level, by an upper bound | not built | a bound needs the weights themselves, which is the cost |
| fewer joins, or a cheap threshold before the model | not considered | misses joins |

Also: normalisation does the same steps with cheaper primitives (a byte table for ASCII, `str.replace` of the few
characters present instead of `str.translate`, no NFKC pass over text already in NFKC form, `str.split` for white
space), and the score of a raw window already seen is remembered (17 % of join rows repeat).

## Why the results are the same

- No threshold, join or row changed; `window.py` is untouched.
- Copied sums: the weights of the grams starting at position `i` of a window `t` depend on `t[i:i+5]` only. They are
  copied from another window only where the two *normalised strings* are compared and found equal: a common
  beginning of length `p` gives positions up to `p - 5`; a common end of length `q` gives its last `q - 2`
  positions, including the shorter grams at the very end. Nothing is assumed about pieces, cuts or scripts, so
  there is no "simple" case to detect and no fallback.
- Feature counts: a window of `size` characters (the text plus two spaces) has `3 * size - 9` character n-grams.
  That formula needs `size >= 5`: a scored window has `MIN_TOKENS` (3) tokens, so at least 3 characters plus the
  two spaces. A window too short for spans adds the same weights with plain sums.
- A span (`SPAN` = 96 characters, `3 * SPAN - 9` n-grams) is the prefix-sum difference up to `hi - 4` plus the
  three grams starting at `hi - 4` and `hi - 3` that still fit. Its tokens are those wholly inside it, found by
  bisecting the token offsets (shifted by the leading space).
- `prepare` stops counting once `MIN_TOKENS` tokens hold a letter; only "at least that many" was ever used.
  `t.isalpha()` is a shortcut before the `_ALPHA` search: a token it accepts has a character `_ALPHA` matches
  (true for every code point).
- `_ZEROS` (`0{2,}`) is run only when the text contains `"00"`, `_HEXTOK` only when it contains `"0"`: without
  them neither pattern can match.
- NFKC is skipped for a text of at most `NFKC_KEEP` characters that `unicodedata.is_normalized` accepts. The
  old code normalised it chunk by chunk (`nfkc_prefix`). That gives the text back because a substring of a
  normalised string is normalised (Unicode UAX #15, "Concatenation of Normalized Strings"), so every chunk is
  left as it is. This rests on that rule and on CPython following it; it is also tested on generated text.
- Characters: `str.split` and `\s` agree on white space, the ASCII byte table equals casefold plus digits to 0.
  `_translate` replaces keys one by one. No replacement is itself a key, so the order is free and `translate` on
  a partly replaced text gives the same result, which makes the fallback exact at any point. The searches find
  every key, and no key lies before the position a search resumes from. White space and tables are checked over
  every code point.
- Remembered scores: `Model.z` is a function of the raw window and the weights; the cache belongs to the model
  object and is keyed on the whole window.
- The tests named `semantic_joins` (`tests/semantic/test_sem_joins.py`) compare every score with the plain
  scoring and fail when a copy is one position too long. They are the only tie between inference and
  `features()`, which training uses.

## Bounds

At most 129 windows' sums and 4096 scores (raw windows of at most 512 characters) per model: a few MB. Weights are
treated as immutable, as before.

## Results (against commit 8d1501f)

- `mast_sem_check.sh 400 SEED 0.5` (the orchestrator's check, a gateway session), seeds 1 2 3 7 11 23: no line differs; worker CPU 0.44-0.50 of before (it moves with the load: the two trees run one after the other, and under load seed 5 gave up to 0.57). With both interleaved in one process, 6 seeds: 0.42-0.45.
- 500-character results, in process: joins 27.4 -> 12.2-12.5 ms for 65k characters; the result itself 0.93 -> 0.63 ms.
- 12k / 100k results: 0.72-0.76 / 0.88-0.92 of before; 100k of distinct words 0.73.
- Hostile inputs (identical findings). Large lines of astral emoji: 0.93-1.0 of before; lines with shared ends
  and different middles 0.65. The worst found is text of many distinct invisible characters, which
  `_translate` replaces a few of and then translates: a search over 700 random shapes for each of 6 seeds gave at
  most 1.9 of before on 60k characters (1.8 -> 3.5 ms; the old cost there is small because little is left to
  score). An earlier version, which collected every match first, reached 4-5.
