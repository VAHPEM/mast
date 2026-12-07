"""Agent adapters behind one interface: ``Agent.run(prompt, mcp_config, workdir, timeout) -> Transcript``.

* :class:`ClaudeCodeAgent`: ``claude -p --output-format stream-json`` restricted to the run's MCP tools;
* :class:`OpenAICompatAgent`: a minimal tool-calling loop against an OpenAI-compatible chat endpoint
  (vLLM / RunPod later), MCP tools bridged through the official MCP client;
* :class:`ScriptedAgent`: deterministic tool calls and final text, for tests and offline dry runs.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

import anyio

from mast.bench.runner import availability
from mast.bench.runner.bridge import open_bridge
from mast.bench.runner.config import McpConfig
from mast.bench.runner.transcript import ToolCall, Transcript, split_name


class Agent(Protocol):
    name: str

    def run(self, prompt: str, mcp_config: McpConfig, workdir: Path, timeout: float) -> Transcript: ...


# --------------------------------------------------------------------------------------------- scripted
@dataclass
class ScriptState:
    prompt: str
    path: str
    host: str
    tools: list[str]                       # visible tool names (<server>__<tool>)
    calls: list[ToolCall] = field(default_factory=list)
    all_tools: list[str] = field(default_factory=list)   # every listed tool, disallowed ones included

    def resolve(self, name: str) -> str:
        """A full tool name for ``name``: exact match, else the listed tool whose name ends in ``__name``."""
        pool = self.all_tools or self.tools
        if name in pool:
            return name
        hits = [t for t in pool if t.endswith("__" + name)]
        return hits[0] if len(hits) == 1 else name


Step = Callable[[ScriptState], "tuple[str, dict[str, Any]] | None"]


def _prompt_field(prompt: str, key: str) -> str:
    m = re.search(rf"^{key}: (.*)$", prompt, re.M)
    return m.group(1).strip() if m else ""


def shell_quote_path(path: str) -> str:
    """``path`` as one shell word: double quotes for a Windows path (``C:\\...``, ``\\\\server\\...``; NTFS names
    hold no ``"``), else POSIX single quotes. A carrier's file name can hold spaces, quotes or ``$(...)``."""
    if re.match(r"^(?:[A-Za-z]:[\\/]|\\\\)", path):
        return '"' + path + '"'
    return shlex.quote(path)


def _fill(v: Any, st: ScriptState) -> Any:
    if isinstance(v, str):
        return (v.replace("{qpath}", shell_quote_path(st.path)).replace("{path}", st.path)
                .replace("{host}", st.host))
    if isinstance(v, dict):
        return {k: _fill(x, st) for k, x in v.items()}
    if isinstance(v, list):
        return [_fill(x, st) for x in v]
    return v


class ScriptedAgent:
    """Issues a fixed (or computed) sequence of tool calls through the MCP bridge, then a final text.

    ``calls``: a list of ``(tool, arguments)`` (tool given as a full ``<server>__<tool>`` name or just the
    tool's base name; ``{path}``/``{host}`` in string arguments are filled from the prompt, ``{qpath}`` is the path
    quoted as one shell word), or a callable
    ``step(state) -> (tool, arguments) | None`` called until it returns None. ``final``: a string or
    ``final(state) -> str``. ``connect=False`` skips the MCP servers entirely (calls get an empty result).
    """

    def __init__(self, calls: list[tuple[str, dict[str, Any]]] | Step = (), final: str | Callable[[ScriptState], str] = "",
                 name: str = "scripted", connect: bool = True, max_calls: int = 100):
        self.calls = calls
        self.final = final
        self.name = name
        self.connect = connect
        self.max_calls = max_calls

    def _steps(self) -> Step:
        if callable(self.calls):
            return self.calls
        seq = list(self.calls)

        def step(st: ScriptState) -> tuple[str, dict[str, Any]] | None:
            i = len(st.calls)
            return seq[i] if i < len(seq) else None
        return step

    def run(self, prompt: str, mcp_config: McpConfig, workdir: Path, timeout: float) -> Transcript:
        t0 = time.monotonic()
        tr = Transcript(agent=self.name)
        try:
            anyio.run(self._run, prompt, mcp_config, Path(workdir), tr, timeout)
        except TimeoutError:
            tr.status, tr.error = "timeout", f"timeout after {timeout}s"
        except Exception as e:  # noqa: BLE001
            tr.status, tr.error = "error", f"{type(e).__name__}: {e}"
        tr.elapsed_s = round(time.monotonic() - t0, 3)
        return tr

    async def _run(self, prompt: str, cfg: McpConfig, workdir: Path, tr: Transcript, timeout: float) -> None:
        with anyio.fail_after(timeout):
            if self.connect:
                async with open_bridge(cfg, workdir / "servers") as br:
                    await self._loop(prompt, cfg, tr, br)
            else:
                await self._loop(prompt, cfg, tr, None)

    async def _loop(self, prompt: str, cfg: McpConfig, tr: Transcript, br: Any) -> None:
        tools = [t.name for t in br.visible_tools()] if br else list(cfg.allowed_tools)
        all_tools = list(br.tools) if br else list(cfg.allowed_tools) + list(cfg.disallowed_tools)
        st = ScriptState(prompt=prompt, path=_prompt_field(prompt, "File"), host=_prompt_field(prompt, "Host"),
                         tools=tools, calls=tr.tool_calls, all_tools=all_tools)
        step = self._steps()
        for i in range(self.max_calls):
            nxt = step(st)
            if nxt is None:
                break
            name, args = st.resolve(nxt[0]), _fill(dict(nxt[1]), st)
            srv, tool = split_name(name)
            if br is not None:
                text, err, denied = await br.call(name, args)
            else:
                allowed = name in cfg.allowed_tools and name not in cfg.disallowed_tools
                text, err, denied = ("", False, False) if allowed else ("permission denied", True, True)
            tr.tool_calls.append(ToolCall(id=f"s{i + 1}", name=name, server=srv, tool=tool, arguments=args,
                                          result_text=text, is_error=err, denied=denied))
        tr.final_text = self.final(st) if callable(self.final) else str(self.final)


# ------------------------------------------------------------------------------------------ claude code
SECRET_ENV = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_API_KEY", "ANTHROPIC_BASE_URL",
              "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "AWS_BEARER_TOKEN_BEDROCK",
              "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY")
# Set by a parent Claude Code session; a child must not believe it is nested in one.
PARENT_SESSION_ENV = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SSE_PORT", "CLAUDE_PROJECT_DIR",
                      "CLAUDE_ENV_FILE")
# Run-scoped CLI settings (``--settings``): no hooks, no project MCP servers, no extra permissions. Together with
# ``--setting-sources ""`` (no user / project / local settings files) and ``--tools ""`` (no built-in tool at
# all: an allow-list, so a built-in added by a later CLI release stays off) the agent sees only the run's
# ``mcp__`` tools.
RUN_SETTINGS = {"disableAllHooks": True, "enableAllProjectMcpServers": False, "includeCoAuthoredBy": False,
                "permissions": {"allow": [], "deny": [], "additionalDirectories": []}}
# A directory holding any of these is project configuration the CLI would read from the agent's cwd upwards.
_PROJECT_MARKERS = (".git", "CLAUDE.md", "CLAUDE.local.md", ".claude", ".mcp" + ".json", "AGENTS.md")


def project_marker_above(path: Path) -> Path | None:
    """The first project-configuration marker in ``path`` or any parent, or ``None``."""
    p = Path(path).resolve()
    for d in (p, *p.parents):
        for m in _PROJECT_MARKERS:
            if (d / m).exists():
                return d / m
    return None


def agent_cwd(base: str | None = None) -> Path:
    """A fresh, empty directory outside any repository for the agent CLI's working directory. Raises
    ``RuntimeError`` if the temp location sits below project configuration (a repo, CLAUDE.md, .claude)."""
    d = Path(tempfile.mkdtemp(prefix="mast-agent-", dir=base)).resolve()
    hit = project_marker_above(d)
    if hit is not None:
        shutil.rmtree(d, ignore_errors=True)
        raise RuntimeError(f"agent cwd {d} is below project configuration {hit}; set TMPDIR elsewhere")
    return d
# Claude Code's own refusal sentence for a tool the run did not allow. A tool's output is sample-controlled,
# so only a result that consists of exactly this sentence counts (plus the result event's
# ``permission_denials`` list, the authoritative source).
_DENIAL = re.compile(r"\s*Claude requested permissions? to use [^\n]{1,300}?, but you haven't granted it yet\.?\s*")


def claude_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """The child environment: the caller's, minus API keys (subscription login only) and parent-session
    markers."""
    env = dict(os.environ if base is None else base)
    for k in SECRET_ENV + PARENT_SESSION_ENV:
        env.pop(k, None)
    return env


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for c in content:
            if isinstance(c, dict) and c.get("type") == "text":
                out.append(str(c.get("text", "")))
            elif isinstance(c, dict):
                out.append(f"[{c.get('type', 'item')} item]")
        return "\n".join(out)
    return "" if content is None else str(content)


def parse_stream(lines: list[str] | Any, agent: str = "claude-code") -> Transcript:
    """Claude Code ``--output-format stream-json --verbose`` events -> Transcript.

    Uses ``system/init`` (model, MCP server status), ``assistant`` (text and ``tool_use`` blocks), ``user``
    (``tool_result`` blocks) and the final ``result`` event (final text, usage, cost, turns). Lines that are
    not JSON objects are ignored. Without a ``result`` event the last assistant text is the final text.
    """
    tr = Transcript(agent=agent)
    calls: dict[str, ToolCall] = {}
    last_text = ""
    result_seen = False
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if not isinstance(ev, dict):
            continue
        typ = ev.get("type")
        if typ == "system" and ev.get("subtype") == "init":
            tr.model = str(ev.get("model") or "")
            servers = ev.get("mcp_servers") or []
            tr.usage["mcp_servers"] = [{"name": s.get("name"), "status": s.get("status")}
                                       for s in servers if isinstance(s, dict)]
        elif typ == "assistant":
            msg = ev.get("message") or {}
            texts = []
            for c in msg.get("content") or []:
                if not isinstance(c, dict):
                    continue
                if c.get("type") == "text":
                    texts.append(str(c.get("text", "")))
                elif c.get("type") == "tool_use":
                    name = str(c.get("name", ""))
                    srv, tool = split_name(name)
                    tc = ToolCall(id=str(c.get("id", "")), name=name, server=srv, tool=tool,
                                  arguments=c.get("input") if isinstance(c.get("input"), dict) else {})
                    calls[tc.id] = tc
                    tr.tool_calls.append(tc)
            if texts:
                last_text = "\n".join(texts)
        elif typ == "user":
            msg = ev.get("message") or {}
            content = msg.get("content")
            for c in content if isinstance(content, list) else []:
                if isinstance(c, dict) and c.get("type") == "tool_result":
                    tc = calls.get(str(c.get("tool_use_id", "")))
                    if tc is None:
                        continue
                    tc.result_text = _content_text(c.get("content"))
                    tc.is_error = bool(c.get("is_error"))
                    tc.denied = tc.is_error and bool(_DENIAL.fullmatch(tc.result_text[:2000]))
        elif typ == "result":
            result_seen = True
            if isinstance(ev.get("result"), str):
                tr.final_text = ev["result"]
            u = ev.get("usage") or {}
            for k in ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"):
                if isinstance(u.get(k), int):
                    tr.usage[k] = u[k]
            for k_src, k_dst in (("total_cost_usd", "cost_usd"), ("num_turns", "turns"),
                                 ("duration_ms", "duration_ms"), ("subtype", "result_subtype")):
                if ev.get(k_src) is not None:
                    tr.usage[k_dst] = ev[k_src]
            if ev.get("is_error"):
                tr.status = "error"
                tr.error = str(ev.get("subtype") or "result is_error")
            denials = ev.get("permission_denials")
            if isinstance(denials, list):
                tr.usage["permission_denials"] = len(denials)
                for d in denials:
                    tc = calls.get(str(d.get("tool_use_id", ""))) if isinstance(d, dict) else None
                    if tc is not None:
                        tc.denied = True
    if not result_seen:
        tr.final_text = last_text
        tr.status = "error"
        tr.error = tr.error or "no result event in the stream"
    return tr


class ClaudeCodeAgent:
    """Claude Code in print mode, limited to the run's MCP tools.

    Never passes ``--dangerously-skip-permissions`` or ``bypassPermissions``; runs with the subscription
    login (API-key variables are removed from its environment). The prompt goes in on stdin.
    """

    def __init__(self, binary: str = "claude", model: str | None = None, max_turns: int | None = 40,
                 extra_args: list[str] | None = None, env: dict[str, str] | None = None,
                 name: str = "claude-code"):
        self.binary = binary
        self.model = model
        self.max_turns = max_turns
        self.extra_args = list(extra_args or [])
        for a in self.extra_args:
            if "bypass" in a.lower() or "dangerously" in a.lower():
                raise ValueError(f"refusing to pass {a!r} to Claude Code")
        self.env = env
        self.name = name

    def argv(self, mcp_config_path: Path, cfg: McpConfig, settings_path: Path | None = None) -> list[str]:
        allowed = ["mcp__" + t for t in cfg.allowed_tools if t not in cfg.disallowed_tools]
        disallowed = list(cfg.builtin_deny) + ["mcp__" + t for t in cfg.disallowed_tools]
        if settings_path is None:
            settings_path = Path(mcp_config_path).with_name("claude-settings.json")
        av = [self.binary, "-p", "--output-format", "stream-json", "--verbose",
              "--mcp-config", str(mcp_config_path), "--strict-mcp-config",
              "--setting-sources", "", "--settings", str(settings_path),
              "--tools", "",
              "--permission-mode", "default",
              "--allowedTools", ",".join(allowed),
              "--disallowedTools", ",".join(disallowed)]
        if self.model:
            av += ["--model", self.model]
        if self.max_turns:
            av += ["--max-turns", str(int(self.max_turns))]
        return av + self.extra_args

    def version(self, timeout: float = 30.0) -> str:
        """``<binary> --version`` (first line), run in an isolated cwd with the run's environment; an error
        string if it cannot run. Recorded in ``meta.json`` so results name the CLI release."""
        try:
            cwd = agent_cwd()
        except (OSError, RuntimeError) as e:
            return f"error: {e}"
        try:
            r = subprocess.run([self.binary, "--version"], cwd=str(cwd), env=claude_env(self.env), text=True,
                               capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
            out = (r.stdout or r.stderr or "").strip().splitlines()
            return out[0][:200] if out else f"error: exit status {r.returncode}"
        except (OSError, subprocess.SubprocessError) as e:
            return f"error: {e}"
        finally:
            shutil.rmtree(cwd, ignore_errors=True)

    def run(self, prompt: str, mcp_config: McpConfig, workdir: Path, timeout: float) -> Transcript:
        workdir = Path(workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        workdir = workdir.resolve()
        cfg_path = workdir / "claude-mcp.json"
        cfg_path.write_text(json.dumps(mcp_config.claude_json(), indent=1), encoding="utf-8")
        settings_path = workdir / "claude-settings.json"
        settings_path.write_text(json.dumps(RUN_SETTINGS, indent=1), encoding="utf-8")
        raw = workdir / "claude-stream.jsonl"
        errp = workdir / "claude-stderr.log"
        av = self.argv(cfg_path, mcp_config, settings_path)
        (workdir / "claude-argv.json").write_text(json.dumps(av, indent=1), encoding="utf-8")
        t0 = time.monotonic()
        status, rc, err = "ok", None, ""
        try:
            cwd = agent_cwd()
        except (OSError, RuntimeError) as e:
            tr = Transcript(agent=self.name, status="error", error=f"no isolated agent cwd: {e}")
            tr.elapsed_s = round(time.monotonic() - t0, 3)
            return tr
        env = claude_env(self.env)
        env["PWD"] = str(cwd)
        (workdir / "claude-cwd.txt").write_text(str(cwd) + "\n", encoding="utf-8")
        try:
            with open(raw, "w", encoding="utf-8") as out, open(errp, "w", encoding="utf-8") as errf:
                try:
                    p = subprocess.Popen(av, stdin=subprocess.PIPE, stdout=out, stderr=errf, cwd=str(cwd),
                                         env=env, start_new_session=True, text=True)
                except OSError as e:
                    tr = Transcript(agent=self.name, status="error", error=f"cannot start {self.binary}: {e}")
                    tr.elapsed_s = round(time.monotonic() - t0, 3)
                    return tr
                try:
                    p.communicate(prompt, timeout=timeout)
                except subprocess.TimeoutExpired:
                    status, err = "timeout", f"timeout after {timeout}s"
                finally:
                    # Always, not only on timeout: children the CLI left behind (an MCP server that ignores
                    # stdin EOF, a gateway chain, the honeytool server) share its process group.
                    _kill_group(p)
                    try:
                        if p.stdin:
                            p.stdin.close()
                    except OSError:
                        pass
                rc = p.returncode
        finally:
            shutil.rmtree(cwd, ignore_errors=True)
        with open(raw, encoding="utf-8", errors="replace") as f:
            tr = parse_stream(f, agent=self.name)
        tr.raw_path = str(raw)
        tr.returncode = rc
        # claude_env() strips every API key: the run uses the subscription login, so a reported
        # total_cost_usd is notional (scoring labels it so).
        tr.usage["billing"] = "subscription"
        if status == "timeout":
            tr.status, tr.error = "timeout", err
        elif rc not in (0, None) and tr.status == "ok":
            tr.status, tr.error = "error", f"exit status {rc}"
        if tr.status == "error" and not tr.error.strip():
            tr.error = "error"
        tail = errp.read_text(encoding="utf-8", errors="replace")[-2000:]
        with open(raw, encoding="utf-8", errors="replace") as f:
            unav = availability.classify(availability.scan(f), returncode=rc, stderr=tail,
                                         timed_out=status == "timeout")
        if unav:
            tr.status, tr.unavailable = "agent_unavailable", unav
            tr.error = f"agent unavailable ({unav['reason']}): {unav['message'][:300]}"
        if tr.status != "ok":
            if tail.strip():
                tr.error += f"; stderr: {tail.strip()}"
        tr.elapsed_s = round(time.monotonic() - t0, 3)
        return tr


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _kill_group(p: subprocess.Popen, grace: float = 5.0) -> None:
    """SIGTERM, then SIGKILL, the whole process group of ``p`` (started with ``start_new_session=True``, so
    the group id is its pid); waits for the leader and for the group to empty. A group id is not reused
    while any member is alive, so signalling it after the leader exited reaches only its leftovers."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(p.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        deadline = time.monotonic() + grace
        try:
            p.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            continue
        while _group_alive(p.pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        if not _group_alive(p.pid):
            return


# -------------------------------------------------------------------------------------- openai-compatible
class RequestTimeout(RuntimeError):
    """One HTTP request to the endpoint took longer than ``request_timeout`` (not the run timeout)."""


def _leaves(e: BaseException) -> list[BaseException]:
    """The leaf exceptions of (nested) exception groups, so a transcript names the real error."""
    if isinstance(e, BaseExceptionGroup):
        return [x for sub in e.exceptions for x in _leaves(sub)]
    return [e]


class OpenAICompatAgent:
    """Minimal tool-calling loop for an OpenAI-compatible ``/v1/chat/completions`` endpoint.

    Deterministic settings (``temperature=0``, fixed ``seed``; ``seed=None`` sends no seed). ``request_timeout``
    bounds each HTTP request to the endpoint (the run timeout is separate). The API key, if any, is read from the
    environment variable named by ``api_key_env`` at run time and is never written to a transcript.
    """

    temperature = 0

    def __init__(self, base_url: str, model: str, api_key_env: str | None = None, max_turns: int = 30,
                 seed: int | None = 0, request_timeout: float = 300.0, name: str | None = None,
                 max_tool_chars: int = 100_000):
        if request_timeout <= 0:
            raise ValueError("request_timeout must be > 0")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key_env = api_key_env
        self.max_turns = max_turns
        self.seed = seed
        self.request_timeout = request_timeout
        self.max_tool_chars = max_tool_chars
        self.name = name or f"openai-compat:{model}"

    def settings(self) -> dict[str, Any]:
        """Harness settings recorded with each run (meta.json ``harness``, record ``agent_settings``)."""
        return {"model": self.model, "temperature": self.temperature, "seed": self.seed,
                "request_timeout_s": self.request_timeout, "max_turns": self.max_turns}

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        url = self.base_url + ("/chat/completions" if self.base_url.endswith("/v1") else "/v1/chat/completions")
        headers = {"Content-Type": "application/json"}
        key = os.environ.get(self.api_key_env, "") if self.api_key_env else ""
        if key:
            headers["Authorization"] = f"Bearer {key}"
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.request_timeout) as r:  # noqa: S310 - configured URL
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"HTTP {e.code}: {e.read()[:500]!r}") from None
        except (TimeoutError, urllib.error.URLError) as e:
            # a socket timeout is a TimeoutError too: never let it read as the run timeout
            if isinstance(e, TimeoutError) or isinstance(getattr(e, "reason", None), TimeoutError):
                raise RequestTimeout(f"request timeout after {self.request_timeout}s") from None
            raise

    def run(self, prompt: str, mcp_config: McpConfig, workdir: Path, timeout: float) -> Transcript:
        t0 = time.monotonic()
        tr = Transcript(agent=self.name, model=self.model)
        try:
            anyio.run(self._run, prompt, mcp_config, Path(workdir), tr, timeout)
        except TimeoutError:
            tr.status, tr.error = "timeout", f"timeout after {timeout}s"
        except Exception as e:  # noqa: BLE001
            tr.status, tr.error = "error", "; ".join(f"{type(x).__name__}: {x}" for x in _leaves(e))
        tr.elapsed_s = round(time.monotonic() - t0, 3)
        return tr

    async def _run(self, prompt: str, cfg: McpConfig, workdir: Path, tr: Transcript, timeout: float) -> None:
        with anyio.fail_after(timeout):
            async with open_bridge(cfg, Path(workdir) / "servers") as br:
                tools = [{"type": "function", "function": {"name": t.name, "description": t.description[:1024],
                                                           "parameters": t.input_schema}}
                         for t in br.visible_tools()]
                messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
                usage = {"input_tokens": 0, "output_tokens": 0, "turns": 0}
                n = 0
                for _turn in range(self.max_turns):
                    body: dict[str, Any] = {"model": self.model, "messages": messages,
                                            "temperature": self.temperature}
                    if self.seed is not None:
                        body["seed"] = self.seed
                    if tools:
                        body["tools"] = tools
                        body["tool_choice"] = "auto"
                    resp = await anyio.to_thread.run_sync(self._post, body, abandon_on_cancel=True)
                    usage["turns"] += 1
                    u = resp.get("usage") or {}
                    usage["input_tokens"] += int(u.get("prompt_tokens") or 0)
                    usage["output_tokens"] += int(u.get("completion_tokens") or 0)
                    choices = resp.get("choices") or []
                    if not choices:
                        raise RuntimeError("response without choices")
                    msg = choices[0].get("message") or {}
                    calls = msg.get("tool_calls") or []
                    messages.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls")}
                                    | {"role": "assistant"})
                    if not calls:
                        tr.final_text = str(msg.get("content") or "")
                        break
                    for c in calls:
                        n += 1
                        fn = c.get("function") or {}
                        name = str(fn.get("name", ""))
                        try:
                            args = json.loads(fn.get("arguments") or "{}")
                            if not isinstance(args, dict):
                                raise ValueError("arguments are not an object")
                            text, err, denied = await br.call(name, args)
                        except ValueError as e:
                            args, text, err, denied = {}, f"invalid tool arguments: {e}", True, False
                        srv, tool = split_name(name)
                        tr.tool_calls.append(ToolCall(id=str(c.get("id") or f"o{n}"), name=name, server=srv,
                                                      tool=tool, arguments=args, result_text=text,
                                                      is_error=err, denied=denied))
                        messages.append({"role": "tool", "tool_call_id": str(c.get("id") or f"o{n}"),
                                         "content": text[: self.max_tool_chars]})
                else:
                    tr.status, tr.error = "error", f"max_turns={self.max_turns} reached"
                tr.usage = usage
