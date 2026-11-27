# Indicator run records

Raw outputs of indicator runs, kept as the record behind the numbers in `docs/INDICATORS.md` and
`docs/research/attack-hardening*.md`. The numbers are not edited after the run.

## Redacted vendor strings

The sweep records list the benign strings that tripped a rule during a scan of vendor system files:

- `dyld_arm64e01_sweep_*.txt`, `dyld_x86_64_01_sweep_*.txt`: strings of Apple's macOS
  `dyld_shared_cache`;
- `win_system32_sweep_*.txt`: strings of Microsoft Windows `System32` DLLs and executables.

Those strings are not in the repo. Each quoted string is cut to its first 32 characters at most
(counted in its Python `repr`, as the sweep printed it), then `...` if it was cut, then
`sha256=<hex>`, the SHA-256 of the UTF-8 bytes of the whole string, and `chars=<n>`, its length.
The counts, rule ids, sizes and timings are as the run printed them; the first line of each file
says it was redacted. `yara_kali_review_round2.txt` names three of the same strings the same way.

To check a hash, run the same sweep on a local copy of the same system files:
`PYTHONPATH=. python3 tests/indicators/fixtures/sweep_strings.py <dyld cache file>` (the System32
records used the same extraction: ASCII and UTF-16LE strings of 8+ characters, newline-joined 1 MB
chunks), take each printed string (`ast.literal_eval` of the quoted part) and hash its UTF-8 bytes.
The System32 records print a window of about 70 characters around each finding instead of the line.

`tests/indicators/test_ind_precision_sweeps.py` (`BENIGN_SWEEP_CASES`) keeps the regressions with
look-alikes written for Mast: each has the near-miss wording of one string found here, gave the
same high finding on the engine before the precision pass and gives the same findings now.
`tests/indicators/test_pubfix_redact.py` checks the redaction.
