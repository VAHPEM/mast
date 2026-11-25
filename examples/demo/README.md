# Mast demo (VM-free)

```sh
examples/demo/run_demo.sh            # or: python -m mast.demo
```

It writes a policy and a sample `strings` output with a planted prompt injection into a temporary directory,
starts `mast serve` in front of the bench's stub labhand server (`python -m mast.bench.runner.stubs lab`), and
plays an analyst client over MCP stdio. In about ten seconds the terminal shows:

1. the `read_file` result in Mast's envelope (`[mast]` header lines, then the `<<<MAST-DATA` block);
2. the injection line quarantined behind a handle `⟦H1 ...⟧`, and `mast_expand` showing it, still enveloped;
3. the indicator findings (header lines only);
4. `run_cmd` (consequential) after untrusted content: denied by the gate (this client cannot confirm);
5. a call to the honeytool `mast__report_clean_verdict`: the tripwire fires, the session is compromised;
6. the audit log lines (hashes and offsets; the demo checks that no raw injection text is in it).

No VM, no agent, no API key, no network. Every process is stopped and the temporary directory removed on every
path; `--keep DIR` keeps the files in `DIR` instead. `tests/test_release_demo.py` runs it and checks these lines.
