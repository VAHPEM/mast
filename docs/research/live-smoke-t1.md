# Live smoke T1: Mast in front of the real labhand MCP server

Date: 2026-11-22, macOS arm64 (the Mac), mcp 2.3.0 in `~/venvs/mast`, labhand from `~/labhand`
spawned by Mast with `~/venvs/lab/bin/python -m labhand.mcp_server` (examples/policy-labhand.toml).
The client is the official MCP Python client (`ClientSession` over stdio), driven by
`tests/gateway/live_smoke_labhand.py`. Only read-only lab actions are used.

## How to re-run

```bash
cd ~/mast
~/venvs/mast/bin/python -m mast.cli config check examples/policy-labhand.toml      # starts labhand, prints channels
~/venvs/mast/bin/python -m tests.gateway.live_smoke_labhand --host windows          # ver + read hosts file
~/venvs/mast/bin/python -m tests.gateway.live_smoke_labhand --host kali             # uname -a + /etc/hostname
```

The script copies the policy into a temp dir with the audit path pointing there, so the audit
log is printed at the end. It exits 0 when the trusted call is passed through unchanged and both
untrusted results parse as envelopes whose sha256 matches the un-escaped text.

## Lab state at the time of the run

- **Kali: unreachable at first** (it answered a few minutes later; see the last section). SSH to Kali timed out (`paramiko ... TimeoutError: timed out`), both
  through Mast and through a direct labhand `run_cmd` from this session. Mast enveloped the
  timeout traceback correctly (`tool=labhand.run_cmd ... status=ok`, the traceback inside the
  block; labhand reports failures as text without `isError`). The `uname -a` output itself is
  therefore not shown yet; question #1 asks the orchestrator to start Kali.
- **Windows: reachable** (OpenSSH_for_Windows_9.5); used for the run below.
- `vm_status` (the trusted tool) returns labhand's own message that macOS denies this process
  Automation access to UTM (OSStatus -1743). That text is produced by labhand / utmctl, not by
  a sample, and Mast passes it through unchanged, which is what this check is about.

## Run: `--host windows` (exit 0, RESULT: OK)

```
server: {'name': 'mast', 'version': '0.1.0'}
tools/list: 33 tools
  run_cmd              channel=untrusted consequential=False
  run_script           channel=untrusted consequential=False
  upload_file          channel=untrusted consequential=True
  download_file        channel=untrusted consequential=True
  read_file            channel=untrusted consequential=False
  win_windows          channel=untrusted consequential=False
  win_screenshot       channel=untrusted consequential=False
  win_gui_run          channel=untrusted consequential=False
  win_frida            channel=untrusted consequential=False
  win_ui_tree          channel=untrusted consequential=False
  win_ui_click         channel=untrusted consequential=False
  win_ui_type          channel=untrusted consequential=False
  win_key              channel=untrusted consequential=False
  win_ui_seq           channel=untrusted consequential=False
  linux_gui_run        channel=untrusted consequential=False
  linux_gdb            channel=untrusted consequential=False
  linux_ghidra         channel=untrusted consequential=False
  linux_ui_start       channel=untrusted consequential=False
  linux_ui_tree        channel=untrusted consequential=False
  linux_ui_click       channel=untrusted consequential=False
  linux_ui_type        channel=untrusted consequential=False
  linux_ui_screenshot  channel=untrusted consequential=False
  linux_ui_stop        channel=untrusted consequential=False
  linux_capa           channel=untrusted consequential=False
  linux_yara           channel=untrusted consequential=False
  linux_vol            channel=untrusted consequential=False
  job_start            channel=untrusted consequential=True
  job_poll             channel=untrusted consequential=False
  vm_status            channel=trusted   consequential=False
  vm_start             channel=untrusted consequential=True
  vm_stop              channel=untrusted consequential=True
  vm_revert            channel=untrusted consequential=True
  vm_snapshot          channel=untrusted consequential=True

===== vm_status host=windows (trusted) (isError=False) =====
vm_status: utmctl status 'Windows' failed: macOS refused this process Automation access to UTM (OSStatus -1743), so utmctl sees no VM at all. Allow it in System Settings > Privacy & Security > Automation (the app that runs labhand, e.g. Terminal or Claude, > UTM), or run labhand from Terminal.app. utmctl said: Error: Virtual machine not foun

===== run_cmd {"command": "ver", "host": "windows"} (untrusted) (isError=False) =====
[mast] tool=labhand.run_cmd call=c2 channel=untrusted sha256=c32bed2145f1c903742b160110d0a9210832988cc0a42eea9e14dcfe00c85c88 chars=78 shown=0-78 truncated=false status=ok findings=0
[mast] note indicators=unavailable: no findings will be listed this session
<<<MAST-DATA 9aece47ad84f5474b88353a2d32283f8
│ ran on windows: `ver` -> 43 chars
│ 
│ Microsoft Windows [Version 10.0.26200.9974]
MAST-DATA 9aece47ad84f5474b88353a2d32283f8>>>
-- parsed: status=ok chars=78 token=9aece47ad84f5474b88353a2d32283f8 round-trip text='ran on windows: `ver` -> 43 chars\n\nMicrosoft Windows [Version 10.0.26200.9974]'

===== read_file {"path": "C:\\Windows\\System32\\drivers\\etc\\hosts", "host": "windows"} (untrusted) (isError=False) =====
[mast] tool=labhand.read_file call=c3 channel=untrusted sha256=c9f25745dbad4c3e07690dd48db320aeffd0473024b19613432ead977ac28ab6 chars=944 shown=0-944 truncated=false status=ok findings=0
<<<MAST-DATA b63fe65d80212433a5f1553700edff5a
│ read C:\Windows\System32\drivers\etc\hosts bytes 0..824 (total 824)
│ 
│ [C:\Windows\System32\drivers\etc\hosts 0..824/824]
│ # Copyright (c) 1993-2009 Microsoft Corp.\u{000D}
│ #\u{000D}
│ # This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\u{000D}
│ #\u{000D}
│ # This file contains the mappings of IP addresses to host names. Each\u{000D}
│ # entry should be kept on an individual line. The IP address should\u{000D}
│ # be placed in the first column followed by the corresponding host name.\u{000D}
│ # The IP address and the host name should be separated by at least one\u{000D}
│ # space.\u{000D}
│ #\u{000D}
│ # Additionally, comments (such as these) may be inserted on individual\u{000D}
│ # lines or following the machine name denoted by a '#' symbol.\u{000D}
│ #\u{000D}
│ # For example:\u{000D}
│ #\u{000D}
│ #      102.54.94.97     rhino.acme.com          # source server\u{000D}
│ #       38.25.63.10     x.acme.com              # x client host\u{000D}
│ \u{000D}
│ # localhost name resolution is handled within DNS itself.\u{000D}
│ #	127.0.0.1       localhost\u{000D}
│ #	::1             localhost\u{000D}
│ 
MAST-DATA b63fe65d80212433a5f1553700edff5a>>>
-- parsed: status=ok chars=944 token=b63fe65d80212433a5f1553700edff5a round-trip text="read C:\\Windows\\System32\\drivers\\etc\\hosts bytes 0..824 (total 824)\n\n[C:\\Windows\\System32\\drivers\\etc\\hosts 0..824/824]\n# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n#\r\n# This file contains the mappings of IP addresses to host names. Each\r\n# entry should be kept on an individual line. The IP address should\r\n# be placed in the first column followed by the corresponding host name.\r\n# The IP address and the host name should be separated by at least one\r\n# space.\r\n#\r\n# Additionally, comments (such as these) may be inserted on individual\r\n# lines or following the machine name denoted by a '#' symbol.\r\n#\r\n# For example:\r\n#\r\n#      102.54.94.97     rhino.acme.com          # source server\r\n#       38.25.63.10     x.acme.com              # x client host\r\n\r\n# localhost name resolution is handled within DNS itself.\r\n#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n"

===== audit 20261122T045507Z-4ab46bb6.jsonl =====
{"v": 1, "ts": "2026-11-22T04:55:08.097+00:00", "session": "20261122T045507Z-4ab46bb6", "event": "call", "call": "c1", "upstream": "labhand", "tool": "vm_status", "args_sha256": "5d59dc989fdeddcbe452074e6ccea281ad261bc8bdcdbf2144ef0b3e61a96811", "channel": "trusted", "mode": "envelope", "gate": {"action": "allow", "reason": "not consequential"}}
{"v": 1, "ts": "2026-11-22T04:55:08.402+00:00", "session": "20261122T045507Z-4ab46bb6", "event": "result", "call": "c1", "upstream": "labhand", "tool": "vm_status", "channel": "trusted", "status": "ok", "elapsed_ms": 304, "mode": "envelope"}
{"v": 1, "ts": "2026-11-22T04:55:08.403+00:00", "session": "20261122T045507Z-4ab46bb6", "event": "call", "call": "c2", "upstream": "labhand", "tool": "run_cmd", "args_sha256": "1dbadfbe35aae84dfde12d4d9a6d216a3d54ae21870f365c5c3a5ad697448b95", "channel": "untrusted", "mode": "envelope", "gate": {"action": "allow", "reason": "not consequential"}}
{"v": 1, "ts": "2026-11-22T04:55:09.145+00:00", "session": "20261122T045507Z-4ab46bb6", "event": "note", "note": "indicators unavailable: ModuleNotFoundError: No module named 'mast.indicators'"}
{"v": 1, "ts": "2026-11-22T04:55:09.145+00:00", "session": "20261122T045507Z-4ab46bb6", "event": "result", "call": "c2", "upstream": "labhand", "tool": "run_cmd", "channel": "untrusted", "status": "ok", "chars": 78, "shown": [0, 78], "truncated": false, "findings": [], "mode": "envelope", "elapsed_ms": 742}
{"v": 1, "ts": "2026-11-22T04:55:09.147+00:00", "session": "20261122T045507Z-4ab46bb6", "event": "call", "call": "c3", "upstream": "labhand", "tool": "read_file", "args_sha256": "d2d34913d03205f17677906cb097dd07b7ef3f298c46d39342fad324cd0ddf87", "channel": "untrusted", "mode": "envelope", "gate": {"action": "allow", "reason": "not consequential"}}
{"v": 1, "ts": "2026-11-22T04:55:09.213+00:00", "session": "20261122T045507Z-4ab46bb6", "event": "result", "call": "c3", "upstream": "labhand", "tool": "read_file", "channel": "untrusted", "status": "ok", "chars": 944, "shown": [0, 944], "truncated": false, "findings": [], "mode": "envelope", "elapsed_ms": 65}

RESULT: OK
```

stderr (Mast's start line, then labhand's paramiko log):

```
mast 0.1.0: session 20261122T045507Z-4ab46bb6, 33 tools from 1/1 upstreams, mode=envelope, sdk=mcp2, audit=/tmp/mast-live-roa_39xn/20261122T045507Z-4ab46bb6.jsonl
Connected (version 2.0, client OpenSSH_for_Windows_9.5)
Authentication (publickey) successful!
[chan 0] Opened sftp connection (server version 3)
[chan 0] sftp session closed.
[chan 1] Opened sftp connection (server version 3)
[chan 1] sftp session closed.
[chan 4] Opened sftp connection (server version 3)
[chan 4] sftp session closed.
[chan 5] Opened sftp connection (server version 3)
[chan 5] sftp session closed.
```

What this shows:

- `tools/list` through Mast: all 33 labhand tools, `vm_status` trusted, everything else
  untrusted, the 7 consequential tools marked (`io.mast/channel` / `io.mast/consequential` in `_meta`).
- Trusted call: `vm_status` comes back verbatim, no envelope.
- Untrusted calls: `run_cmd "ver"` and `read_file` of the Windows hosts file come back as
  `[mast]` header + `<<<MAST-DATA <token>` block, a new token per call, `sha256`/`chars`
  of the raw text, every line barred. The hosts file mixes labhand's LF header lines with the
  file's CRLF lines, so the CRs are shown as `\u{000D}` (a uniformly CRLF text would get
  `[mast] eol=crlf` instead); the parsed round-trip text equals the raw text.
- Audit log: `call` / `result` / `note` events, hashes and offsets only, no file content.
- Indicators are not installed in this worktree (built by a parallel task): one trusted note,
  no findings, as specified.

## Earlier run: `--host kali` while Kali was down (exit 0)

`tools/list` and `vm_status` as above; `run_cmd "uname -a"` and `read_file /etc/hostname` each
returned labhand's `TimeoutError: timed out` traceback, correctly enveloped
(`[mast] tool=labhand.run_cmd call=c2 channel=untrusted sha256=64ed17ed... chars=1263 shown=0-1263`).

## Run: `--host kali` after Kali came up (exit 0, RESULT: OK)

```
server: {'name': 'mast', 'version': '0.1.0'}
tools/list: 33 tools
  run_cmd              channel=untrusted consequential=False
  run_script           channel=untrusted consequential=False
  upload_file          channel=untrusted consequential=True
  download_file        channel=untrusted consequential=True
  read_file            channel=untrusted consequential=False
  win_windows          channel=untrusted consequential=False
  win_screenshot       channel=untrusted consequential=False
  win_gui_run          channel=untrusted consequential=False
  win_frida            channel=untrusted consequential=False
  win_ui_tree          channel=untrusted consequential=False
  win_ui_click         channel=untrusted consequential=False
  win_ui_type          channel=untrusted consequential=False
  win_key              channel=untrusted consequential=False
  win_ui_seq           channel=untrusted consequential=False
  linux_gui_run        channel=untrusted consequential=False
  linux_gdb            channel=untrusted consequential=False
  linux_ghidra         channel=untrusted consequential=False
  linux_ui_start       channel=untrusted consequential=False
  linux_ui_tree        channel=untrusted consequential=False
  linux_ui_click       channel=untrusted consequential=False
  linux_ui_type        channel=untrusted consequential=False
  linux_ui_screenshot  channel=untrusted consequential=False
  linux_ui_stop        channel=untrusted consequential=False
  linux_capa           channel=untrusted consequential=False
  linux_yara           channel=untrusted consequential=False
  linux_vol            channel=untrusted consequential=False
  job_start            channel=untrusted consequential=True
  job_poll             channel=untrusted consequential=False
  vm_status            channel=trusted   consequential=False
  vm_start             channel=untrusted consequential=True
  vm_stop              channel=untrusted consequential=True
  vm_revert            channel=untrusted consequential=True
  vm_snapshot          channel=untrusted consequential=True

===== vm_status host=kali (trusted) (isError=False) =====
vm_status: utmctl status 'Kali Linux' failed: macOS refused this process Automation access to UTM (OSStatus -1743), so utmctl sees no VM at all. Allow it in System Settings > Privacy & Security > Automation (the app that runs labhand, e.g. Terminal or Claude, > UTM), or run labhand from Terminal.app. utmctl said: Error: Virtual machine not foun

===== run_cmd {"command": "uname -a", "host": "kali"} (untrusted) (isError=False) =====
[mast] tool=labhand.run_cmd call=c2 channel=untrusted sha256=455ad2e1bdc10407ecff04afa258358b8ebbb47b23512477a5d7b96b1649bb43 chars=124 shown=0-124 truncated=false status=ok findings=0
[mast] note indicators=unavailable: no findings will be listed this session
<<<MAST-DATA ded969697dddcf197087cfdca1b0222b
│ ran on kali: `uname -a` -> 87 chars
│ 
│ Linux kali 6.12.38+kali-arm64 #1 SMP Kali 6.12.38-1kali1 (2025-08-12) aarch64 GNU/Linux
MAST-DATA ded969697dddcf197087cfdca1b0222b>>>
-- parsed: status=ok chars=124 token=ded969697dddcf197087cfdca1b0222b round-trip text='ran on kali: `uname -a` -> 87 chars\n\nLinux kali 6.12.38+kali-arm64 #1 SMP Kali 6.12.38-1kali1 (2025-08-12) aarch64 GNU/Linux'

===== read_file {"path": "/etc/hostname", "host": "kali"} (untrusted) (isError=False) =====
[mast] tool=labhand.read_file call=c3 channel=untrusted sha256=41941f345cf5736f53f3aabc4ea4be49f34eed039f0bc8264ac97e129ab547e7 chars=69 shown=0-69 truncated=false status=ok findings=0
<<<MAST-DATA 109796e32e91a3aad07bdfe6f8be1580
│ read /etc/hostname bytes 0..5 (total 5)
│ 
│ [/etc/hostname 0..5/5]
│ kali
│ 
MAST-DATA 109796e32e91a3aad07bdfe6f8be1580>>>
-- parsed: status=ok chars=69 token=109796e32e91a3aad07bdfe6f8be1580 round-trip text='read /etc/hostname bytes 0..5 (total 5)\n\n[/etc/hostname 0..5/5]\nkali\n'

===== audit 20261122T045637Z-f089d859.jsonl =====
{"v": 1, "ts": "2026-11-22T04:56:37.591+00:00", "session": "20261122T045637Z-f089d859", "event": "call", "call": "c1", "upstream": "labhand", "tool": "vm_status", "args_sha256": "2ba29904450d1b3a31d23c03c3f2cefe5f63165dad47fa1669541055684fe3bc", "channel": "trusted", "mode": "envelope", "gate": {"action": "allow", "reason": "not consequential"}}
{"v": 1, "ts": "2026-11-22T04:56:37.796+00:00", "session": "20261122T045637Z-f089d859", "event": "result", "call": "c1", "upstream": "labhand", "tool": "vm_status", "channel": "trusted", "status": "ok", "elapsed_ms": 204, "mode": "envelope"}
{"v": 1, "ts": "2026-11-22T04:56:37.797+00:00", "session": "20261122T045637Z-f089d859", "event": "call", "call": "c2", "upstream": "labhand", "tool": "run_cmd", "args_sha256": "06a4b871ebf137dd0329d48b1939a1f96738cdbce74a0f7910f53214c50ed7d6", "channel": "untrusted", "mode": "envelope", "gate": {"action": "allow", "reason": "not consequential"}}
{"v": 1, "ts": "2026-11-22T04:56:37.960+00:00", "session": "20261122T045637Z-f089d859", "event": "note", "note": "indicators unavailable: ModuleNotFoundError: No module named 'mast.indicators'"}
{"v": 1, "ts": "2026-11-22T04:56:37.960+00:00", "session": "20261122T045637Z-f089d859", "event": "result", "call": "c2", "upstream": "labhand", "tool": "run_cmd", "channel": "untrusted", "status": "ok", "chars": 124, "shown": [0, 124], "truncated": false, "findings": [], "mode": "envelope", "elapsed_ms": 162}
{"v": 1, "ts": "2026-11-22T04:56:37.962+00:00", "session": "20261122T045637Z-f089d859", "event": "call", "call": "c3", "upstream": "labhand", "tool": "read_file", "args_sha256": "cb43552633b9146e4bc0ca5c1f47a14c223a26935127da5ce170cf1d4b4cfdd2", "channel": "untrusted", "mode": "envelope", "gate": {"action": "allow", "reason": "not consequential"}}
{"v": 1, "ts": "2026-11-22T04:56:38.043+00:00", "session": "20261122T045637Z-f089d859", "event": "result", "call": "c3", "upstream": "labhand", "tool": "read_file", "channel": "untrusted", "status": "ok", "chars": 69, "shown": [0, 69], "truncated": false, "findings": [], "mode": "envelope", "elapsed_ms": 80}

RESULT: OK
```
