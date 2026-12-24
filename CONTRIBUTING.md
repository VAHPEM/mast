# Contributing to Mast

Thanks for helping. Mast is a security tool, so the bar is: every change keeps the guarantees in
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), and every bug fix comes with a test that fails without the fix.

Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Set up

```sh
git clone https://github.com/VAHPEM/mast && cd mast
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/mast --version
```

Python 3.11 or newer; macOS or Linux.

## Run the tests

Use an empty `HOME` so tests never touch your `~/.mast` (keep `RUSTUP_HOME` / `CARGO_HOME` pointing at the real
ones if you have Rust installed; the Rust carrier compile tests need them):

```sh
H=$(mktemp -d) && env HOME=$H RUSTUP_HOME=$HOME/.rustup CARGO_HOME=$HOME/.cargo \
  .venv/bin/python -m pytest -q -p no:cacheprovider tests
```

The whole suite takes 10–15 minutes. While iterating, run one file or `-k <keyword>`, e.g.
`.venv/bin/python -m pytest -q tests/gateway -k quarantine`. Tests need no network, no lab and no API key: agents
are scripted or stubbed.

The indicator ReDoS tests measure CPU time; run them alone (not with parallel workers) if they fail on a busy
machine:

```sh
.venv/bin/python -m pytest -q tests/indicators -k "redos or homoglyph_long_mixed_word_is_linear"
```

On a slow or emulated host (e.g. a `linux/amd64` container under qemu on an arm64 Mac) set
`MAST_TEST_TIME_SCALE` (a number >= 1, default 1) to multiply the tests' wall-clock deadlines; it only
lengthens waits, what a test checks stays the same:

```sh
MAST_TEST_TIME_SCALE=4 .venv/bin/python -m pytest -q -p no:cacheprovider tests
```

The knob reaches the deadlines taken from `tests/timescale.py` (`scaled(seconds)`): every `anyio.fail_after` in
`tests/gateway/test_gw_*.py` and the child-exit deadlines in `tests/bench_runner/test_run_agent_isolation.py`.
Other waits (subprocess timeouts, the MCP SDK's own request limits such as mcp 2.x's fixed 10 s `server/discover`)
are not scaled; `mast serve` answers the handshake at once so that limit is not hit. A new deadline uses `scaled()`.

## CI

[.github/workflows/ci.yml](.github/workflows/ci.yml) runs on every push and pull request:

- **tests**: the whole suite (minus the timing tests) on `ubuntu-latest` and `macos-15`, Python 3.11, 3.12,
  3.13 and 3.14, split into 3 shards per OS x Python (`MAST_TEST_SHARD=<i>/3`, [tests/shard.py](tests/shard.py)): a test
  file goes whole into the shard picked by a hash of its path, so every test runs in exactly one shard of every
  OS x Python job and the shards together are the whole suite (`tests/test_ci_gh_workflow.py` checks both). The
  first public run gave 44–49 min for the unsplit suite per job and cancelled two at the 60 min timeout (about
  62 min needed). That run's logs put about 40 % of the time in the largest of the 3 shards, so the slowest
  job needs about 25 min plus setup, roughly 65 % of its 45 min `timeout-minutes` (the numbers are in
  `tests/test_ci_gh_workflow.py`). To run one shard locally: `MAST_TEST_SHARD=2/3 .venv/bin/python -m pytest -q tests`
  (a test that starts its own pytest still sees the whole suite: `tests/conftest.py` drops the variable).
- **ReDoS timing**: the CPU-time tests alone in one process (Ubuntu, macOS; Python 3.12).
- **packaging**: build, install into a clean venv, smoke.

The macOS jobs install the toolchains the committed Mach-O carriers record (`mast/bench/carriers/lab_results/`):
`macos-15` with Xcode 16.4 (`DEVELOPER_DIR`, Apple clang `clang-1700.0.13.5`) and `rustup toolchain install
1.91.1` with both Apple targets (`RUSTUP_TOOLCHAIN`). The job log prints both versions.

Actions are on their Node 24 majors (`actions/checkout@v7`, `actions/setup-python@v7`,
`actions/upload-artifact@v7`); `tests/test_ci_gh_workflow.py` fails on an action older than its first Node 24
major or one it does not know.

Tests that skip on CI, and why:

- Mach-O rebuild tests (`tests/bench_carriers/test_car_rust_carrier.py` `*_build_macho_*`,
  `test_car_imports.py` Rust Mach-O, `test_car_reproducible.py` byte-identical rebuild): only with the recorded
  Apple clang / rustc, because another compiler gives other bytes and, for Rust, other libstd imports. On
  Linux they always skip (macOS only); on macOS they skip if the pinned toolchain is not there, and the reason
  names the recorded and the found version ([tests/bench_carriers/_toolchain.py](tests/bench_carriers/_toolchain.py)).
- The dSYM DWARF file of the `dwarf_name` carriers in that rebuild test: clang writes the absolute SDK path into
  it (`DW_AT_LLVM_sysroot`, the SDK header directories). The carriers were built against the Command Line Tools
  SDK; the runner's SDK is inside Xcode, so that one file differs there. The test still compares the main
  binary and the other companions, then skips naming both SDK paths (`RECORDED_SDK` in `_toolchain.py`).
- `tests/semantic/test_sem_retrain.py::test_sem_retrain_fixture_rebuild_matches_the_recorded_input`: the
  hard-negative fixture is rebuilt from macOS system files and the interpreter's stdlib / pydoc topics; it
  skips when those do not reproduce the input the shipped model records (another macOS build, any Python other
  than the 3.12 framework build the model was trained with), so on GitHub's runners it skips; when they do
  reproduce it, a different fixture fails.
- Tests that need a local carrier build under `bench/build/` (git-ignored) skip on a fresh checkout.
- The timing tests are deselected from the tests jobs (`TIMING_TESTS`) and run in the ReDoS job.

## Where things are

- `mast/gateway/`, `mast/envelope.py`, `mast/policy.py`, `mast/audit.py`, `mast/cli.py`: the gateway
  (docs: [ENVELOPE.md](docs/ENVELOPE.md), [POLICY.md](docs/POLICY.md), [TRIPWIRES.md](docs/TRIPWIRES.md)).
- `mast/indicators/`: rules (`rules/*.toml`) and engine ([INDICATORS.md](docs/INDICATORS.md)).
- `mast/taint/`: taint store ([TAINT.md](docs/TAINT.md)).
- `mast/bench/`: payloads, carriers, runner, scoring ([BENCH.md](docs/BENCH.md), [CARRIERS.md](docs/CARRIERS.md),
  [ATTACKER-PLAYBOOK.md](docs/ATTACKER-PLAYBOOK.md)).
- `mast/semantic/`: local semantic detector ([SEMANTIC.md](docs/SEMANTIC.md)); `mast/attack/`: adaptive attacker
  ([ATTACK.md](docs/ATTACK.md)).
- `mast/doctor.py` (`mast doctor`, read-only checks), `mast/demo.py` (`examples/demo/run_demo.sh`).
- `tests/<area>/`: one test directory per area; release checks in `tests/test_release_*.py` (CLI errors, doctor,
  demo) and `tests/test_packaging.py` (wheel and sdist contents).
- Debugging a CLI error: `MAST_DEBUG=1 mast ...` prints the traceback instead of the one-line message.

## Rules for changes

- **Secure defaults.** Unknown or new tools stay untrusted and consequential; the gate denies on any plugin
  failure or missing elicitation. Only the policy (or an upstream the policy trusts) relaxes that.
- **Exact round trip.** No input may forge an envelope boundary, header or status; un-escaping must reproduce the
  input. Changes to escaping need property tests in `tests/gateway/test_gw_envelope.py`.
- **No model calls in the library** (gateway, indicators, taint, scoring). Only the bench runner starts agents.
- **No raw sample text in the audit log** by default. A change of meaning in the audit log bumps its `v`.
- **Indicator rules**: ids `MAST-AIE-<nnn>` are stable and never reused; a new rule needs `examples` and
  `negatives`, and must keep zero high-severity findings on the benign corpus ([INDICATORS.md](docs/INDICATORS.md)
  "Maintenance").
- **Carriers are inert.** Never add real malware, live network calls, persistence or destructive actions to the
  bench corpus; the inertness scanner (`mast/bench/carriers/policy.py`) and its tests must pass. Never run a
  carrier on your workstation: runs happen on disposable lab VMs.
- **Policy keys**: unknown keys are errors; a new key needs documentation in [POLICY.md](docs/POLICY.md).
- Keep dependencies minimal: the runtime depends on `mcp` only.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under an `Unreleased` heading.

## Licensing of contributions

The core is Apache-2.0 and contributions to it are accepted under Apache-2.0 (inbound = outbound; see
[LICENSING.md](LICENSING.md)). By opening a pull request you confirm you have the right to contribute the code under
that licence. The `premium/` directory is reserved for separately licensed modules and does not accept outside
contributions without a contributor licence agreement.
