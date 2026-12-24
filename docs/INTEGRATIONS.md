# Integrations

How to put Mast in front of the tool servers you analyse samples with, and how to connect your MCP client to it.
The policy keys are documented in [POLICY.md](POLICY.md); what each setting protects is in
[THREAT-MODEL.md](THREAT-MODEL.md). Every shell command in this file is run by `tests/test_docs_commands.py`
unless marked as needing something the test machine does not have, and every policy below is parsed by it.

## How Mast plugs in

- Mast is a **stdio MCP server** for your client and a **stdio MCP client** for each upstream server listed in the
  policy (`[upstreams.<name>]`). The client starts one `mast serve` process per session.
- One policy can hold several upstreams. With more than one, tools are exposed as `<upstream>__<tool>` (set
  `prefix = true` or `false` to force it).
- Mast starts each upstream with a **minimal environment** (HOME, PATH, ...) plus the upstream's `[env]` table: use
  absolute paths for `command` (for example the full path of `uvx` or of a venv's `python`), and pass the variables
  the server needs explicitly.
- Everything an upstream returns is **untrusted** unless the policy says otherwise, and every tool is
  **consequential** (needs a human's confirmation after untrusted content) unless the policy, or the tool's own
  metadata when the policy trusts it, says it is not. Start strict, then relax read-only tools one by one.
- Check every setup with `mast config check <policy>`: it starts the upstreams, lists each tool with its effective
  channel and consequential flag, and lists the tools that only a default decided.

## Claude Code

Add Mast to the analysis project's `.mcp.json` (absolute paths):

```json
{"mcpServers": {"lab": {"command": "/home/you/mast/.venv/bin/mast",
  "args": ["serve", "--config", "/home/you/mast/examples/policy-labhand.toml"]}}}
```

or from the project directory (this adds it to your local Claude Code config):

<!-- doc-test: skip interactive client; the tests never start Claude Code -->
```sh
claude mcp add lab -- /home/you/mast/.venv/bin/mast serve --config /home/you/mast/examples/policy-labhand.toml
```

Then:

- **Remove the direct entries** of the servers Mast fronts (labhand, ghidra, ...) from every Claude Code config
  scope, so the agent can reach them only through Mast.
- **Restrict built-in tools** that can read sample content outside Mast (shell, file read, web fetch) with Claude
  Code's permission rules, or run the analysis in a project where they are denied. Mast cannot see those calls.
- **Confirmations** use MCP elicitation: Claude Code shows Mast's question and you approve or decline. A client
  without elicitation gets every confirmation denied (fail closed). Some Claude Code surfaces are reported to cut the
  question or not to show it: see "Which clients show the question" below.
- Never run the agent with permission checks disabled (`bypassPermissions`) on hostile samples.
- **Close the bypass with Claude Code's OS sandbox.** Permission rules match command text, so another spelling
  passes them. Claude Code's `sandbox` setting (`enabled: true`, `failIfUnavailable: true`,
  `allowUnsandboxedCommands: false`) enforces at the OS level on every Bash command and its children: deny reads of
  the upstream's credentials (`filesystem.denyRead`, e.g. labhand's SSH key and `.env`), deny writes to Mast's
  policy, audit and taint files and to `.mcp.json` (`filesystem.denyWrite`), and deny the lab hosts and port 22
  (`network.deniedDomains`). The sandbox does not cover the built-in Read / Edit tools, so add matching `Read(...)` /
  `Edit(...)` deny rules, and deny the direct MCP server (`mcp__labhand`) so only `mcp__<mast entry>` remains. MCP
  servers (Mast and its upstreams) run outside the sandbox, as they must. An orchestrator or wrapper that starts the agent can apply this
  set for you.
- Before the first session, run `mast doctor --policy <policy.toml>` (add `--probe` to start the upstreams once).

## Other MCP clients

Any client that launches stdio servers works the same way: the command is `mast`, the arguments are
`serve --config <policy>`. The `mcpServers` shape above is also what Claude Desktop (`claude_desktop_config.json`)
and most editor clients use. If the client cannot run a console script, use the venv's Python:

```json
{"mcpServers": {"lab": {"command": "/home/you/mast/.venv/bin/python",
  "args": ["-m", "mast.cli", "serve", "--config", "/home/you/mast/examples/policy-labhand.toml"]}}}
```

## Which clients show the question

Mast's confirmation needs a client that shows MCP form elicitations to a person. The issues
were read on 2026-12-03; "untested" means not tried with Mast:

| client | shows the question? | source |
|---|---|---|
| Claude Code, terminal | yes, the first 3 lines, then `… (+11 more lines)`: the tool and the reason, and the arguments on lines 2-3, not cut by the client; with a long argument line 1 starts `Mast [SHORTENED]: run ...` and lines 2-3 show the start of the value and the other argument. `Ctrl+O` shows the call's arguments, not the rest of the question; `Esc` is a `cancel` (denied, audit outcome `cancelled`) | tested by the maintainers on 2026-12-04 with 2.1.336, macOS arm64, 80 columns; the 3-line limit is also reported in [claude-code#102766](https://github.com/anthropics/claude-code/issues/102766), open |
| Claude Code, VS Code extension | reported: no, it declines without asking | [claude-code#98256](https://github.com/anthropics/claude-code/issues/98256), open; untested |
| Claude desktop app, Code tab | reported: no, it declines without asking, after about 0.5 s | [claude-code#105334](https://github.com/anthropics/claude-code/issues/105334), open; untested |
| a client without form elicitation | no; Mast denies at once and says so | tested with the MCP SDK's client (`tests/gateway/test_gw_gate.py`) |
| any other client | unknown | untested |

Because of the first row the tool, the reason and the arguments are on the first three lines, and line 1 says
`[SHORTENED]` when Mast did not fit them there completely ([POLICY.md](POLICY.md) "Confirmation message"). Keep the window at
80 columns or more: a narrower one can cut a line itself, without that mark. Read all the arguments before you
approve such a call (in Claude Code's terminal with `Ctrl+O`), or decline it.

When the agent reports `the answer came after N ms, too fast for a person`, the client probably never showed the
question. The call stays denied. Use a client that shows it; only if the tool really is harmless,
set `consequential = false` for it in the policy. The audit log's `gate` events have `confirmation_outcome` and
`confirmation_waited_ms`.

## A generic stdio MCP server

Start from this template and replace the command. Everything is untrusted and consequential until you list a tool:

```toml
[upstreams.mytool]
command = "/opt/mytool/.venv/bin/python"      # absolute path; Mast passes a minimal environment
args = ["-m", "mytool.mcp_server"]
default_channel = "untrusted"
default_consequential = true
trust_upstream_meta = false                   # the server's own _meta / annotations can only make a tool stricter
timeout = 300

[upstreams.mytool.env]
MYTOOL_HOME = "/opt/mytool"

[upstreams.mytool.tools.read_report]          # a read-only tool: no confirmation needed
consequential = false
```

The README's quick start does exactly this with a toy server; run it to see the envelope and the gate.

## labhand

The complete policy is [examples/policy-labhand.toml](../examples/policy-labhand.toml), the strict default. What it
sets:

- every tool untrusted except `vm_status` (trusted);
- a short read-only allow-list not consequential (`read_file`, `win_windows`, `win_ui_tree`, `linux_ui_tree`,
  `vm_status`, `linux_capa`, `linux_yara`, `linux_vol`, `win_screenshot`, `linux_ui_screenshot`, `job_poll`);
  everything else consequential: code execution (`run_cmd`, `run_script`, `linux_ghidra`, debuggers, GUI runs, jobs),
  input injection, VM power and snapshots, file transfer, and any tool labhand adds later;
- three honeytools, a per-session canary written to a file and given to labhand in `MAST_SESSION_CANARY`;
- tool-schema pinning on and a 900 s call timeout (Ghidra and VM start can take minutes).

[examples/policy-labhand-isolated-lab.toml](../examples/policy-labhand-isolated-lab.toml) is for a network-isolated,
disposable lab where running the sample is the point: execution and input tools are not consequential, so the agent
works without asking; VM power, snapshots and file transfer stay consequential. Read POLICY.md "Two labhand
policies" for the trade-off before using it.

Set `LABHAND_DIR` (in the environment Mast starts with, e.g. the client's `env` entry for it) if your labhand
checkout is not `~/labhand`, edit `command` and the key path if yours differ, then check it:

<!-- doc-test: skip needs a labhand checkout (the policy is parsed by tests/gateway/test_gw_docs_examples.py) -->
```sh
/home/you/mast/.venv/bin/mast config check /home/you/mast/examples/policy-labhand.toml
```

## rust-deobf

rust-deobf's MCP server (`scripts/mcp_server.py`) declares on every tool which channel it belongs to and whether it
is consequential, with the `_meta` keys `io.mast/channel` and `io.mast/consequential`. Mast reads them; with
`trust_upstream_meta = false` they can only make a tool stricter, so state the relaxed ones in the policy too:

```toml
[upstreams.rustdeobf]
command = "/opt/rust-deobf/.venv/bin/python"
args = ["/opt/rust-deobf/scripts/mcp_server.py"]
default_channel = "untrusted"                 # decoded strings are exactly where a hidden payload becomes readable
trust_upstream_meta = false
timeout = 600

[upstreams.rustdeobf.tools.detect]            # format / architecture from a fixed vocabulary
channel = "trusted"
consequential = false
[upstreams.rustdeobf.tools.metadata]
consequential = false
[upstreams.rustdeobf.tools.triage]
consequential = false
[upstreams.rustdeobf.tools.recover]
consequential = false
[upstreams.rustdeobf.tools.annotations]
consequential = false
# push_annotations writes into a decompiler database: left consequential (secure default)
```

## GhidraMCP

GhidraMCP's stdio bridge talks to the Ghidra plugin over HTTP on the loopback interface. Decompiler output,
strings, names and comments are sample content; the renaming, commenting and retyping tools change the analysis
database (a steered agent can plant misleading names for the next reader), so they stay consequential.

The complete policy is [`examples/policy-ghidramcp.toml`](../examples/policy-ghidramcp.toml): 22 reading tools are not
consequential, the 8 writing tools are. Its tool names are those the bridge 2.0.0 (commit `1e98025`) served on
2026-12-04 with a program open in the Ghidra 12.1.3 GUI on ARM64 Kali; each was called through Mast. x86-64 hosts,
Windows, macOS and the headless mode are untested. Numbers and failures:
[integration-ghidramcp.md](research/integration-ghidramcp.md). Two things to know:

- Once the session has read sample text, every rename, comment or type change asks for a confirmation. The scripted
  triage session (5 renames, 7 comments, 1 prototype) asked 13 times.
- Only the first CodeBrowser window gets the plugin's port. A program opened in a second window is not served, and the
  bridge goes on answering for the first one: check `get_program_info`.

Install the bridge into its own venv, at the commit that was run. Mast then starts that file and downloads nothing. The
commit pins GhidraMCP, not its Python dependencies (the run had `mcp` 1.30.0 and `requests` 2.34.2):

<!-- doc-test: skip needs network access (GitHub and PyPI) -->
```sh
git clone https://github.com/LaurieWired/GhidraMCP
git -C GhidraMCP checkout 1e980252087b2479a21b9ca6d82d5829538651a7
python3 -m venv ~/venvs/ghidra-mcp
~/venvs/ghidra-mcp/bin/pip install ./GhidraMCP
```

The shape of the policy, with one tool of each kind (`command` is the absolute path of that venv's `ghidra-mcp`):

```toml
[upstreams.ghidra]
command = "/home/you/venvs/ghidra-mcp/bin/ghidra-mcp"
args = ["--ghidra-server", "http://127.0.0.1:8080/"]
default_channel = "untrusted"
default_consequential = true
timeout = 600

[upstreams.ghidra.tools.decompile_function]
consequential = false

[upstreams.ghidra.tools.rename_function]
consequential = true
```

Tool names differ between GhidraMCP versions: run `mast config check` and adjust the list. A rule for a tool the
server does not have is ignored; a tool the policy does not name stays untrusted and consequential.

## Hex-Rays IDA MCP

[HexRaysSA/ida-mcp](https://github.com/HexRaysSA/ida-mcp) is the official server and speaks stdio:
`uvx ida-mcp stdio --agent=<label>`. Its README asks for Git, uv, and "IDA 9.4 or higher with idalib and Python
3.11+". Release 20261028.0.3 has six tools:

| tool | what it does | in `examples/policy-ida.toml` |
|---|---|---|
| `reference` | searches the IDA Python API documentation | not consequential |
| `list_databases` | lists the open databases | not consequential |
| `open_database` | loads a binary and analyses it | consequential |
| `execute_python` | runs Python against the open database: all reading and all writing | consequential |
| `save_database` | saves the database | consequential |
| `close_database` | releases the database | consequential |

The complete policy is [examples/policy-ida.toml](../examples/policy-ida.toml). It was **checked against a stub
that serves the published tool list, not against IDA** (`tests/gateway/test_gw_ida_policy.py`; no licence here;
the names were read from the release's source).
Set `command` to the full path of your `uvx`. The first `uvx` run downloads the package, which can take longer
than Mast waits for a server to start, so fetch it once before the first session:

<!-- doc-test: skip downloads ida-mcp from PyPI -->
```sh
uvx ida-mcp@20261028.0.3 --help
/home/you/mast/.venv/bin/mast config check /home/you/mast/examples/policy-ida.toml
```

**The limit of this setup.** `execute_python` is the only way to decompile, list functions or read strings, and it
is the same tool that renames and patches. A policy decides per tool, so it cannot separate the two: once the
session holds untrusted content, nearly every useful call asks the human. Do not mark `execute_python` as not
consequential to get rid of the questions. Read the code before you approve it; a long script does not fit the
question's first lines ("Which clients show the question").

**Mast does not sandbox that Python.** Hex-Rays writes in its
[announcement](https://hex-rays.com/blog/hex-rays-ida-mcp-server) (2026-09-25) that "because IDA does not yet
isolate its Python interpreter from the wider system, the agent can evaluate scripts that reach beyond IDA’s
database", and recommends "running the harness and IDA MCP in a sandboxed environment when dealing with untrusted
data". Do that. Mast's gate is a question to a person, not a boundary around what approved code can do.

## ida-pro-mcp

[mrexodia/ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) now says in its README: "I recommend using the
[Official Hex-Rays IDA MCP Server](https://github.com/HexRaysSA/ida-mcp) instead!". If you use it anyway, its
headless server `idalib-mcp --stdio` is a stdio upstream. It has separate reading tools, so Mast can ask less.

The names below are from the repository's `main` branch on 2026-12-04 (commit `127f4da`, version 2.0.0), read
from its source and **checked against a stub that serves the published tool list, not against IDA**. The latest
release and the PyPI package (so `uvx ida-pro-mcp`) are 1.4.0 from 2025-10-06: its `idalib-mcp` has no `--stdio`
and its tools have older names such as `decompile_function`. Install from the commit into its own venv
and activate idalib as its README says:

<!-- doc-test: skip downloads ida-pro-mcp from GitHub; needs IDA -->
```sh
/opt/ida-pro-mcp/.venv/bin/python -m pip install https://github.com/mrexodia/ida-pro-mcp/archive/127f4da7aaad8a5eceee98b28a82f7387d22cb4f.zip
```

```toml
[upstreams.ida]
command = "/opt/ida-pro-mcp/.venv/bin/idalib-mcp"
args = ["--stdio"]                            # no --unsafe: it adds py_eval, py_exec_file and the debugger tools
default_channel = "untrusted"
default_consequential = true
trust_upstream_meta = false
timeout = 900

[upstreams.ida.tools.idb_list]
consequential = false
[upstreams.ida.tools.list_funcs]
consequential = false
[upstreams.ida.tools.lookup_funcs]
consequential = false
[upstreams.ida.tools.list_globals]
consequential = false
[upstreams.ida.tools.imports]
consequential = false
[upstreams.ida.tools.decompile]
consequential = false
[upstreams.ida.tools.disasm]
consequential = false
[upstreams.ida.tools.xrefs_to]
consequential = false
[upstreams.ida.tools.callees]
consequential = false
[upstreams.ida.tools.find_regex]
consequential = false
[upstreams.ida.tools.get_bytes]
consequential = false
[upstreams.ida.tools.get_string]
consequential = false
[upstreams.ida.tools.int_convert]
consequential = false
# idb_open, idb_close, idb_save, rename, patch, set_type, set_comments, py_eval, py_exec_file: consequential
```

- Every analysis call takes `database=<session id>` (from `idb_open` or `idb_list`).
- `idb_open` asks once the session holds untrusted content. It loads a sample and writes database files.
- The other route, `ida-pro-mcp` over stdio to the plugin inside the IDA GUI, serves what the plugin has enabled.
  An [open issue](https://github.com/mrexodia/ida-pro-mcp/issues/564) reports that the plugin registers the
  code-execution tools by default, and in the same source new tools start enabled. Mast keeps them consequential
  (the policy does not name them), but switch them off in the plugin's configuration if you do not need them. The
  plugin's HTTP port is outside Mast: other local programs can call it directly.
- `mast config check` prints the names your version serves; a tool the policy does not name stays untrusted and
  consequential.

## Servers that only speak HTTP

Mast's upstreams are stdio only. For a server that offers only HTTP, a stdio-to-HTTP bridge can stand in between.
This recipe uses [mcp-proxy](https://github.com/sparfenyuk/mcp-proxy) 0.15.2, the version that was checked; install
it into its own venv:

<!-- doc-test: skip downloads mcp-proxy from PyPI -->
```sh
python3 -m venv /opt/mcp-proxy
/opt/mcp-proxy/bin/python -m pip install mcp-proxy==0.15.2
```

Start the HTTP server yourself, **bound to loopback** (`127.0.0.1`, never `0.0.0.0`), and point the bridge at its
Streamable HTTP URL. The tool in this example is the toy one from the check:

```toml
[upstreams.web]
command = "/opt/mcp-proxy/bin/mcp-proxy"
args = ["--transport", "streamablehttp", "http://127.0.0.1:18431/mcp"]
default_channel = "untrusted"
default_consequential = true
trust_upstream_meta = false
timeout = 300

[upstreams.web.tools.get_strings]             # the toy server's one reading tool
consequential = false
```

**The bridge and the server run outside Mast's control.** Mast starts the bridge as the upstream command and sees
only what the bridge writes on stdio. It does not see or restrict the bridge's HTTP traffic, does not start or
check the HTTP server, and cannot stop other local programs from calling that server's port directly, without
envelope, gate or audit log.

**Pinning** (from Mast's code, not tried through a bridge): Mast pins the tool definitions that the bridge hands
it, under the upstream's name (here `web`). The URL and the identity of the server behind it are not pinned: another
server on that port with the same definitions passes. A changed or new definition is hidden when Mast lists the
tools again (a new session, or a `list_changed` notification); whether the bridge forwards that notification is not
tested.

**Timeouts** (from Mast's code, not tried through a bridge): `timeout` (default 120 s) is how long Mast waits for a
call before it answers `[mast] upstream timeout ...`. It says nothing about the HTTP server, which may go on working
on the request and may still change its database: whether a cancellation reaches it is not tested. At startup Mast
waits 60 s for the bridge to answer.

**What was tested**, once, on 2026-12-03 with Mast at `b853fbc`, not repeated on later code
([record](research/integration-ida-http.md)): one toy tool, `mcp-proxy` 0.15.2, Streamable HTTP, loopback, macOS,
no login. The result arrived in Mast's envelope as untrusted content.

**Not tested:** real HTTP-only RE servers, SSE, pinning and timeouts through the bridge, the confirmation question
through it, a server that is down or goes away, large results, login (tokens, headers, OAuth), TLS, a server on
another machine, Linux and Windows.

## Several servers behind one Mast

Put several `[upstreams.<name>]` tables in one policy (for example labhand, ghidra and rustdeobf): the agent sees
`labhand__run_cmd`, `ghidra__decompile_function`, ... and the gate, budgets, tripwires and taint store cover the
whole session across servers.

## Checking what happened

```sh
mast --version
mast pins show                        # tools pinned per upstream, and pending changes (empty before the first session)
```

After a session:

- the audit log is `~/.mast/audit/<session>.jsonl` (the `[audit] path` of your policy): one JSON line per call,
  result, expansion and gate decision, with hashes and offsets;
- the taint store is next to it (`<session>.taint`); check a report or notes for copied sample text with
  `mast scan` (exit status 1 when it finds some, like `grep`):

<!-- doc-test: skip needs a finished session's taint store; tests/taint covers mast scan -->
```sh
mast scan --store ~/.mast/audit/<session>.taint report.md
```

- `mast pins show` / `mast pins accept <upstream>` after an upstream legitimately changed its tools.
