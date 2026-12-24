"""The thin seam between Mast and the official MCP Python SDK.

Mast works on both SDK lines: mcp 1.x (``mcp.types``, decorator/handler-dict
low-level ``Server``) and mcp 2.x (``mcp_types``, constructor-registered handlers).
Everything else in the gateway handles plain JSON-shaped dicts (``by_alias`` wire
form) and only this module converts between dicts and SDK models.
"""
from __future__ import annotations

import contextlib
import sys
import traceback
from typing import Any, Awaitable, Callable

import anyio

try:  # mcp 2.x
    import mcp.server.mcpserver  # noqa: F401
    import mcp_types as T
    SDK_MAJOR = 2
except ImportError:  # mcp 1.x
    import mcp.types as T  # type: ignore[no-redef]
    SDK_MAJOR = 1

try:  # 2.x: the subscriptions/listen stream of protocol 2026-07-28
    from mcp.server.subscriptions import InMemorySubscriptionBus, ListenHandler, ToolsListChanged
except ImportError:  # 1.x never negotiates that protocol
    InMemorySubscriptionBus = None  # type: ignore[assignment,misc]

from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402
from mcp.server.lowlevel import NotificationOptions, Server  # noqa: E402
from mcp.server.stdio import stdio_server  # noqa: E402

try:  # mcp 2.x
    from mcp import MCPError as _McpError
except ImportError:  # mcp 1.x
    from mcp import McpError as _McpError  # type: ignore[attr-defined,no-redef]

ListToolsFn = Callable[[], Awaitable[list[dict[str, Any]]]]
CallToolFn = Callable[[str, dict[str, Any], "RequestCtx"], Awaitable[dict[str, Any]]]


def dump(model: Any) -> dict[str, Any]:
    """SDK model -> wire-form dict."""
    return model.model_dump(by_alias=True, mode="json", exclude_none=True)


def tool_model(d: dict[str, Any]) -> Any:
    return T.Tool.model_validate(d)


def call_result_model(d: dict[str, Any]) -> Any:
    return T.CallToolResult.model_validate(d)


INTERNAL_ERROR = -32603  # JSON-RPC


class ClientError(Exception):
    """An error whose text the server's author wrote for the client: it is sent as it is."""


def _mcp_error(message: str) -> Exception:
    if SDK_MAJOR >= 2:
        return _McpError(code=INTERNAL_ERROR, message=message)
    return _McpError(T.ErrorData(code=INTERNAL_ERROR, message=message))


@contextlib.contextmanager
def _client_errors():
    """What a failing request handler tells the client, the same on every SDK. Left to itself, mcp
    < 2.4 sends the text of any exception (internals leak) and mcp >= 2.4 of none (Mast's own
    message is lost). Here: a :class:`ClientError`'s text, and for anything else a fixed message;
    the traceback goes to stderr."""
    try:
        yield
    except ClientError as e:
        raise _mcp_error(str(e)) from None
    except Exception:  # noqa: BLE001
        with contextlib.suppress(Exception):
            traceback.print_exc(file=sys.stderr)
        raise _mcp_error("Internal server error") from None


INPUT_REQUIRED_VERSION = "2026-07-28"  # protocol revisions are ISO dates: string order is time order


class RequestCtx:
    """What a tool handler needs from the current request: elicitation.

    Two ways to ask the user: a server-to-client ``elicitation/create`` request
    (handshake-era protocols, needs a back channel), or, from protocol 2026-07-28 on,
    an ``InputRequiredResult`` the client answers by retrying the call with
    ``input_responses`` and the opaque ``request_state``.
    """

    def __init__(self, session: Any, request_id: Any, can_send: bool = True, *,
                 protocol_version: str | None = None,
                 input_responses: dict[str, Any] | None = None,
                 request_state: str | None = None):
        self._session = session
        self._request_id = request_id
        self._can_send = can_send
        self.protocol_version = protocol_version
        self.input_responses = input_responses or {}
        self.request_state = request_state

    def _client_has_form_elicitation(self) -> bool:
        s = self._session
        if s is None:
            return False
        caps = getattr(s, "client_capabilities", None)  # 2.x
        if caps is None:
            params = getattr(s, "client_params", None)  # 1.x
            caps = getattr(params, "capabilities", None)
        el = getattr(caps, "elicitation", None)
        if el is None:
            return False
        # A bare `elicitation: {}` means form support; url-only does not.
        return getattr(el, "form", None) is not None or getattr(el, "url", None) is None

    def uses_input_required(self) -> bool:
        v = self.protocol_version
        return isinstance(v, str) and v >= INPUT_REQUIRED_VERSION

    def elicitation_mode(self) -> str | None:
        """"input_required", "request", or None when the user cannot be asked."""
        if not self._client_has_form_elicitation():
            return None
        if self.uses_input_required():
            return "input_required"
        return "request" if self._can_send else None

    def client_supports_elicitation(self) -> bool:
        return self.elicitation_mode() is not None

    async def elicit(self, message: str, schema: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
        """Ask the user; returns (action, content). Raises when it cannot be sent."""
        s = self._session
        if hasattr(s, "elicit_form"):  # 2.x
            r = await s.elicit_form(message, schema, related_request_id=self._request_id)
        else:  # 1.x
            r = await s.elicit(message=message, requestedSchema=schema,
                               related_request_id=self._request_id)
        return r.action, (r.content or None)


if InMemorySubscriptionBus is not None:
    class _ToolsBus(InMemorySubscriptionBus):
        """The stream has no replay. A client that subscribes after the list changed, and has not
        listed since, is told on subscribing."""

        stale = False

        def subscribe(self, listener: Callable[[Any], None]) -> Callable[[], None]:
            unsubscribe = super().subscribe(listener)
            if self.stale:
                listener(ToolsListChanged())
            return unsubscribe


def build_server(name: str, version: str, instructions: str | None,
                 list_tools: ListToolsFn, call_tool: CallToolFn,
                 on_list_session: Callable[[Any], None] | None = None) -> Server:
    """A low-level SDK server whose tools/list and tools/call go to Mast."""
    if SDK_MAJOR >= 2:
        bus = _ToolsBus() if InMemorySubscriptionBus is not None else None

        async def on_list_tools(ctx: Any, params: Any) -> Any:
            with _client_errors():
                if on_list_session is not None:
                    on_list_session(ctx.session)
                tools = await list_tools()
                if bus is not None:
                    bus.stale = False   # this answer is current
                return T.ListToolsResult(tools=[tool_model(t) for t in tools])

        async def on_call_tool(ctx: Any, params: Any) -> Any:
            with _client_errors():
                proto = getattr(ctx, "protocol_version", None) or getattr(ctx.session, "protocol_version", None)
                responses = {str(k): dump(v) for k, v in (getattr(params, "input_responses", None) or {}).items()}
                rctx = RequestCtx(ctx.session, ctx.request_id,
                                  getattr(ctx.session, "can_send_request", True),
                                  protocol_version=proto if isinstance(proto, str) else None,
                                  input_responses=responses,
                                  request_state=getattr(params, "request_state", None))
                res = await call_tool(params.name, dict(params.arguments or {}), rctx)
                if res.get("resultType") == "input_required":
                    return T.InputRequiredResult.model_validate(res)
                return call_result_model(res)

        listen = {} if bus is None else {"on_subscriptions_listen": ListenHandler(bus)}
        server = Server(name, version=version, instructions=instructions,
                        on_list_tools=on_list_tools, on_call_tool=on_call_tool, **listen)
        server.mast_tools_bus = bus
        return server

    server = Server(name, version=version, instructions=instructions)

    async def h_list(req: Any) -> Any:
        with _client_errors():
            if on_list_session is not None:
                with contextlib.suppress(LookupError):
                    on_list_session(server.request_context.session)
            return T.ServerResult(T.ListToolsResult(tools=[tool_model(t) for t in await list_tools()]))

    async def h_call(req: Any) -> Any:
        with _client_errors():
            try:
                rc = server.request_context
                rctx = RequestCtx(rc.session, rc.request_id)
            except LookupError:
                rctx = RequestCtx(None, None, False)
            res = await call_tool(req.params.name, dict(req.params.arguments or {}), rctx)
            return T.ServerResult(call_result_model(res))

    server.request_handlers[T.ListToolsRequest] = h_list
    server.request_handlers[T.CallToolRequest] = h_call
    return server


async def run_stdio(server: Server) -> None:
    async with stdio_server() as (read, write):
        # tools.listChanged: Mast sends notifications/tools/list_changed (late metadata scan,
        # upstream changes), and a client may only listen for it when it is declared
        options = server.create_initialization_options(NotificationOptions(tools_changed=True))
        await server.run(read, write, options)


@contextlib.asynccontextmanager
async def connect_stdio(command: str, args: list[str], env: dict[str, str] | None,
                        cwd: str | None, errlog: Any = None,
                        on_tools_changed: Callable[[], None] | None = None,
                        max_message_bytes: int | None = None):
    """Start an upstream stdio server and yield an initialized ClientSession.
    ``on_tools_changed`` (synchronous, must not block) is called for every
    ``notifications/tools/list_changed`` the upstream sends. With ``max_message_bytes`` the
    upstream runs behind :mod:`mast.gateway.relay`, which discards longer messages before
    the SDK reads them (so they never occupy Mast's memory)."""
    if max_message_bytes:
        from pathlib import Path
        relay = str(Path(__file__).with_name("relay.py"))
        params = StdioServerParameters(command=sys.executable,
                                       args=["-I", relay, "--max-bytes", str(int(max_message_bytes)), "--",
                                             command, *args], env=env, cwd=cwd)
    else:
        params = StdioServerParameters(command=command, args=list(args), env=env, cwd=cwd)

    async def handler(message: Any) -> None:
        root = getattr(message, "root", message)  # 1.x wraps notifications in ServerNotification
        if on_tools_changed is not None and isinstance(root, T.ToolListChangedNotification):
            on_tools_changed()

    async with _stdio_transport(params, errlog or sys.stderr) as (read, write):
        async with ClientSession(read, write, message_handler=handler) as session:
            await session.initialize()
            yield session


@contextlib.asynccontextmanager
async def _stdio_transport(params: Any, errlog: Any):
    """``stdio_client`` in a task of its own that cancellation does not reach: it is told to close, and so
    always runs its whole shutdown (close stdin, wait, terminate the process group). mcp 1.x, cancelled (a
    connect timeout, Mast stopping), skips that and kills only its direct child: Mast's relay, which then
    cannot stop the upstream. The session reads a clone of the read stream: what the upstream still sends
    during the shutdown is discarded here, else mcp 1.x fails on it and skips the shutdown again."""
    ready, close = anyio.Event(), anyio.Event()
    streams: list[Any] = []
    start_errors: list[Exception] = []

    async def discard(stream: Any) -> None:
        with contextlib.suppress(anyio.ClosedResourceError):
            async for _ in stream:
                pass

    async def hold() -> None:
        with anyio.CancelScope(shield=True):
            try:
                async with anyio.create_task_group() as drain:
                    async with stdio_client(params, errlog=errlog) as (read, write):
                        streams.extend((read.clone() if hasattr(read, "clone") else read, write))
                        ready.set()
                        await close.wait()
                        drain.start_soon(discard, read)
                    drain.cancel_scope.cancel()
            except Exception as e:
                if streams:
                    raise
                # a start failure: raised below as the SDK raised it, without the group of ``drain``
                start_errors.append(e.exceptions[0] if isinstance(e, ExceptionGroup)
                                    and len(e.exceptions) == 1 else e)
            finally:
                ready.set()

    async with anyio.create_task_group() as tg:
        tg.start_soon(hold)
        try:
            await ready.wait()
            if streams:
                yield streams[0], streams[1]
        finally:
            close.set()
    if start_errors:
        raise start_errors[0]


async def list_all_tools(session: Any) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    cursor = None
    for _ in range(1000):  # hard bound against a cursor loop
        if cursor is None:
            res = await session.list_tools()
        elif SDK_MAJOR >= 2:
            res = await session.list_tools(params=T.PaginatedRequestParams(cursor=cursor))
        else:
            res = await session.list_tools(cursor=cursor)
        tools.extend(dump(t) for t in res.tools)
        cursor = getattr(res, "next_cursor", None) or getattr(res, "nextCursor", None)
        if not cursor:
            break
    return tools


async def call_tool(session: Any, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return dump(await session.call_tool(name, arguments))


async def notify_tools_changed(session: Any, server: Any = None) -> None:
    """Best effort: tell the downstream client that Mast's tool list changed. Handshake-era
    protocols: a notification on ``session``. Protocol 2026-07-28: the subscription streams of
    ``server`` (the SDK delivers it nowhere else)."""
    bus = getattr(server, "mast_tools_bus", None)
    if bus is not None:
        bus.stale = True
        await bus.publish(ToolsListChanged())
    send = getattr(session, "send_tool_list_changed", None)
    if send is not None:
        with contextlib.suppress(Exception):
            await send()
