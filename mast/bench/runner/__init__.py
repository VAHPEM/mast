"""Mast bench runner: stage carriers on the lab, run an agent with and without the gateway, record JSONL.

See docs/BENCH.md. Modules: ``transcript`` (data model), ``agents`` (agent adapters), ``bridge`` (MCP
client used by the scripted and OpenAI-compatible agents), ``lab`` (staging through labhand),
``config`` (policy / MCP config per mode), ``honeytools`` (tripwire MCP server), ``gate`` (bench gate
plugin), ``verdict`` (verdict parser), ``select`` (manifest filters), ``core`` (the run loop),
``stubs`` (offline stand-ins for labhand, the gateway and an OpenAI-compatible endpoint).
"""
