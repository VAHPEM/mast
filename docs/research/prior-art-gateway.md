# Prior art: MCP proxies and gateways (checked 2026-11-22)

Question: build Mast's gateway on an existing MCP proxy, or write a thin proxy on the official
SDK? Requirements that decide it: stdio upstream **and** stdio downstream, full control over
tool results (rewrite every text item, drop `structuredContent` / `outputSchema`), a hook before
each call (gate + elicitation), and both official SDK lines (mcp 1.x with `FastMCP`, mcp 2.x
with `MCPServer`), like labhand's server.

How this was checked: PyPI JSON metadata and wheels of `mcp` 1.30.0 / 2.3.0 (grepped
locally), project READMEs and source on GitHub, the docs pages listed below. A research
subagent did the web part; the SDK facts were re-checked in this session against the installed
packages (`~/venvs/mast`: mcp 2.3.0; `~/venvs/mast-mcp1`: mcp 1.30.0).

| project | licence / language | what it is | fit |
|---|---|---|---|
| official `mcp` SDK 1.30.0 / 2.3.0 | MIT, Python | `ClientSession` + `stdio_client`, low-level `Server`, elicitation (`ServerSession.elicit` in 1.x, `elicit_form` in 2.x). **No proxy helper** and no tool-call middleware in either line. 2.x renamed `mcp.server.fastmcp` (now a stub that raises) and moved types to `mcp_types`; the low-level `Server` takes `on_list_tools` / `on_call_tool` in its constructor in 2.x and a `request_handlers` dict / decorators in 1.x. | **build on it** |
| `fastmcp` (PrefectHQ) 4.2.4 | Apache-2.0, Python | `create_proxy()` / `ProxyClient` / `FastMCPProxy`, mounting with `{prefix}_{tool}` namespacing, middleware `on_call_tool(context, call_next)` since 2.9 that can modify results. Pins: 2.14.x and 3.4.x need `mcp>=1.24,<2`; 4.x needs `mcp>=2.3.0,<3`; no version spans both lines. Heavy dependency tree (authlib, cyclopts, websockets, rich, ...). | not as a dependency; middleware shape copied |
| `mcp-proxy` (sparfenyuk) 0.15.0 | MIT, Python | transport bridge stdio <-> SSE / streamable HTTP; no stdio-to-stdio, no hooks; pins `mcp>=1.30,<2`. | no |
| Invariant Gateway 0.0.9 / mcp-scan (Snyk, acquired Invariant 2025-06) | Apache-2.0, Python | LLM-API and MCP proxy tracing into Invariant Explorer, guardrails in its `.gr` language, needs an Invariant API key; `mcp-scan` is now a shim for `snyk-agent-scan` (a scanner). | no (SaaS-coupled) |
| Lasso MCP Gateway 1.2.1 | MIT, Python | launches upstreams from an `mcp.json`, plugin pipeline: secret masking, Presidio PII, a SaaS prompt-injection check, server reputation scan. Masking and detection, not structural escaping. | ideas only |
| Docker MCP Gateway v0.44.3 | MIT, Go | containerised upstreams, `--interceptor before/after` (exec / docker / http) that sees the request / response JSON, `--block-secrets`, `--verify-signatures`, call logging. | no (Go + Docker); interceptor split noted |
| IBM ContextForge 1.1.1 | Apache-2.0, Python | server-scale FastAPI gateway, `tool_pre_invoke` / `tool_post_invoke` plugins (~50). | no (too heavy for a local stdio tool) |
| Microsoft mcp-gateway | MIT, C# | Kubernetes reverse proxy for streamable HTTP; no stdio, no result interception. | no |
| Trail of Bits mcp-context-protector (archived 2026-04) | Apache-2.0, Python | stdio/HTTP wrapper on `ClientSession` + low-level `Server` (Mast's architecture); trust-on-first-use pinning of instructions, tool descriptions and schemas; optional LlamaFirewall scan with a quarantine + `quarantine_release` tool after human approval. Its ANSI option (off by default) only replaces ESC (0x1B) with `ESC` in text content; no other C0/C1, bidi or zero-width handling, images and resources untouched. | closest prior art; pinning idea for the later schema-pinning task; Mast's escaping is much broader |

Research context, not code: spotlighting / datamarking (Hines et al., arXiv:2403.14720) is the
basis of the envelope idea (mark untrusted data so the model can tell it from instructions);
CaMeL (Debenedetti et al., arXiv:2503.18813) separates control flow from data flow with
capabilities, the direction of the gate. Detection-only defences fall to adaptive attacks
(Nasr, Carlini et al.), so Mast's guarantees are structural and indicators are only a signal.
MCP elicitation (spec 2025-11-25): form mode, `accept` / `decline` / `cancel`, clients must
declare the capability, so Mast denies when it is missing.

## Decision

Write a thin proxy on the official SDK:

- upstream side: `ClientSession` + `stdio_client`, one task per upstream so each SDK task group
  nests cleanly (`mast/gateway/core.py`, `UpstreamPool`);
- downstream side: the low-level `Server` (stable in both lines; full control of the result,
  no schema generation from Python signatures as `FastMCP` / `MCPServer` would do);
- one seam (`mast/gateway/compat.py`, ~150 lines) converts SDK models to and from wire-form
  dicts, so the rest of the gateway is SDK-independent. Tested on mcp 1.30.0 and 2.3.0.

Reused ideas: fastmcp's `<prefix>_<tool>` namespacing (Mast uses `__` so a single `_` in an
upstream name stays unambiguous) and `on_call_tool(call_next)` middleware shape (Mast's
pluggable gate); Docker's before/after split (gate before, envelope after); ToB's
quarantine + release tool (Mast's handles + `mast_expand`, bounded and audited, plus the
gate's elicitation for consequential calls). Nothing here escapes untrusted text structurally
with an exact round trip; that part is new.

## URLs read

- https://pypi.org/pypi/mcp/json, https://pypi.org/pypi/mcp/1.30.0/json
- https://gofastmcp.com/servers/providers/proxy, https://gofastmcp.com/servers/middleware, https://pypi.org/pypi/fastmcp-slim/json
- https://github.com/sparfenyuk/mcp-proxy
- https://github.com/invariantlabs-ai/invariant-gateway, https://snyk.io/news/snyk-acquires-invariant-labs-to-accelerate-agentic-ai-security-innovation, https://pypi.org/pypi/snyk-agent-scan/json
- https://github.com/lasso-security/mcp-gateway
- https://github.com/docker/mcp-gateway (docs/generator/reference/mcp_gateway_run.md, examples/interceptors/README.md)
- https://github.com/trailofbits/mcp-context-protector (src/contextprotector/mcp_wrapper.py, wrapper_config.py)
- https://github.com/IBM/mcp-context-forge, https://github.com/microsoft/mcp-gateway
- https://arxiv.org/abs/2403.14720, https://arxiv.org/abs/2503.18813
- https://modelcontextprotocol.io/specification/2025-11-25/client/elicitation

Not verified: StruQ details; whether Docker's after-interceptor can replace a response.
