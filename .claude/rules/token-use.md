# Token use (adds to "Token rules" in CLAUDE.md)

- Web pages: fetch only the page you need, with a narrow question. For repo files, release notes or API data,
  save to a file and `rg` it. Never fetch the same page twice: keep a few lines of notes.
- Many candidates or pages to compare: write the findings to a notes file after each one.
- Bash: any command that may print more than ~100 lines goes to a file; then `rg -n` or `tail -n 20`.
- Files over ~300 lines (`mast/gateway/core.py`, `mast/gateway/indicators_hook.py`, `README.md`): list symbols or
  headings once (`rg -n '^(async )?def |^class |^ +(async )?def |^#' FILE`), then read line ranges. Do not
  re-read a range that is still in context.
- `tests/indicators/fixtures/`, `bench/results/`, `mast/semantic/model/`: search, never read whole.
- Long tests or CI: one blocking or background wait with a timeout, not repeated status checks; run the
  targeted files, not the suite.
