# Scanner start-up: options, numbers, choice (2026-12-04)

macOS arm64, Python 3.12.5 unless noted. The host was shared with other work throughout (load average 6 to 40), so
absolute times are high and noisy; compare numbers within one table. All times are CPU time.

## Where the time goes

A fresh process needs about 5.9 s for import and first scan when idle; almost all of it is `_build()` compiling
about 2400 patterns, among them 449 combined bucket patterns and 1872 per-entry patterns (the combined ones hold
1.6 MB of pattern text, and the per-entry ones repeat it). Of a 6.4 s
build, 5.2 s are in `re._compiler._optimize_charset` (131 827 calls), and 4.6 s of that is one class, the word
class `[a-z0-9Ѐ-ӿ]`: it reaches above U+00FF, so each occurrence builds a 65 536-entry bitmap again.

## Options measured

Build time of the rule set (prototypes; one session, load about 6):

| Option | Build | Note |
|---|---|---|
| as before | 6.0 s | |
| (a1) word class written as one lookaround per part | 2.4 s | pattern text changes |
| (a2) each distinct class computed once (private `re._compiler`) | 1.5 s | compiled code unchanged |
| (b) cache of the compiled code (`marshal` of `_sre` input) | load 0.35 s | 52 MB file |
| (c) compile on first use | 0.19 s | first rule-dense scan +4.17 s |

(a1) and (a2), best of 4, load 16 to 19: (a2) alone 1.63 s, (a1) alone 2.95 s, both 2.07 s.
(a3), sharing the same-position re-check patterns, applies with any of them: 1579 per-entry patterns that can be
used become 632 patterns of what follows the anchor; the 293 that could never be used are not compiled.

Scan time of 500 / 12 000 / 100 000 characters (plain code-like text), start-up and risk:

| Option | Start | 500 / 12k / 100k | Risk | Python |
|---|---|---|---|---|
| (a1)+(a3) | 2.8 to 3.2 s at load 10 to 20 | 0.87 / 5.5 / 39.7 ms (base 0.85 / 5.3 / 37.9) | every boundary of every pattern rewritten | all, public API |
| (a2)+(a3), chosen | 1.6 to 1.9 s at load 11 to 17 (base 9.4 to 10.4 s) | as base, see "Result" | private function; falls back to the normal compile | shortcut on 3.11-3.14 |
| (b) | about 0.4 s | as base (same compiled code) | whoever can write the file can silently turn detection off | private `_sre`; one file per version |
| (c) | about 0.3 s | 1.2 / 7.1 / 46 ms | a hostile text triggers 4 s of compiling inside the per-scan time cap | all |

## Choice

(a2) with (a3).

- (c) is out: the cost moves into the scan, where the per-scan time cap pays it (see `docs/LESSONS.md`).
- (b) is out: not needed for the goal, and it adds a file that decides what is detected. Nothing like it exists
  today (the rules are package files).
- (a1) is out: it is slower than (a2) here and changes the text of every pattern with a word boundary. Adding it
  to (a2) made the build slower (more to parse), not faster.

## Why the findings are the same

**Shared classes (`mast/indicators/_compile.py`).** `_optimize_charset(charset, iscased, fixup, fixes)` returns a
value that depends only on its arguments, and its callers only read it. The remembered result is keyed by the
class items and by the identity of the three other arguments (kept alive with the entry). So `re` produces the
same code. Pattern text and flags are untouched. The wrapper is installed under a lock while the rules are built,
passes calls from other threads straight through, and is removed afterwards, also after an error. It is used only
on CPython 3.11 to 3.14 and only if the function has the expected parameters; otherwise `re` compiles as usual
(slower, same patterns). A change inside CPython that kept the parameters but made the result depend on something
else would need a new minor version, which is not in the list until checked.

**Shared re-check patterns (`_entry_at` in `_engine.py`).** The old per-entry pattern was
`anchor + boundary + rest`, matched at `p` with end limit `p + max_len + 1`. Now:

- `anchor` is an escaped literal, so it matches exactly when `view.startswith(anchor, p)`; it has no
  backtracking, so the rest always starts at `p + len(anchor)`.
- `boundary` is empty or `(?<!W anchor)` placed after the anchor, with `W` the word class. With the anchor known
  to be there, it fails exactly when `p > 0` and `view[p - 1]` is in `W`.
- `rest` is matched at `p + len(anchor)` with the same end limit. A lookbehind in a Python pattern can see before
  the start position, so lookarounds see the same text. Capturing groups are not used, only the match end.
- Entries with the same `rest` text share one compiled pattern. Patterns are immutable.

`export_yara` does not use any of these compiled patterns, and `rules_version()` hashes the rule files only.

Guard: `tests/indicators/test_ind_scanner_start.py` (same compiled code with and without the shortcut for every
rule pattern; every re-check against the whole pattern it replaces; the fallback).

## Result

Chosen code against 7f5357b, Python 3.12.5, load 8 to 20.

- Fresh process, import and first scan: **1.47 s** CPU (base 8.44 s); limit 3.0 s, goal 2 s. Python 3.11.15:
  1.44 s; 3.14.10: 1.65 s (load about 10).
- Extra CPU of the first rule-dense scan over the second: 0.02 s (limit 1.0 s).
- Scan time, both scanners in one process, alternated call by call (two runs; CPU time of the thread):

| Text | base | new (best of the rounds) | median of paired ratios |
|---|---|---|---|
| 500 characters | 2.38 ms | 2.42 ms | -2.7 to -1.3 % |
| 12 000 | 12.8 ms | 12.7 ms | -0.5 to +0.8 % |
| 100 000 | 75.8 ms | 75.2 ms | -0.3 to +0.1 % |
| rule-dense (every rule) | 509 ms | 515 ms | -0.7 to +0.4 % |

  Separate processes were useless at this load: the same comparison swung between -2 % and +15 %. The
  milliseconds are not comparable with the table of options (another text).
- Findings: equal to 7f5357b on 12 526 texts (two seeds) on 3.12 and on 9 526 texts on 3.11 and on 3.14. All
  1150 distinct patterns compile to the same code with and without the shortcut on 3.11 and 3.14 (3.12: the
  test).

## Not covered

Linux is untested until CI. Python 3.13 is not installed here.
`tests/indicators/test_ind_scanner_start.py` passes on 3.11, 3.12 and 3.14; the rest of `tests/indicators` ran on 3.12
only.

A cache or a background build would still lower the wall time of `mast serve` further; neither was needed.
