"""Stub of two IDA MCP servers: tool names only, canned results. Not IDA, and not the servers' own schemas.

Default: Hex-Rays IDA MCP release 20261028.0.3. ``--ida-pro``: mrexodia/ida-pro-mcp at 127f4da,
``idalib-mcp --stdio`` without ``--unsafe`` (no ``@unsafe`` tools, no debugger extension).
``future_tool`` stands for a tool a later release could add, claiming to be read-only."""
from __future__ import annotations

import sys

import anyio

from mast.gateway import compat

READ_ONLY = ("reference", "list_databases")
PUBLISHED = ("open_database", "execute_python", "reference", "list_databases", "save_database",
             "close_database")

IDA_PRO = tuple("""
idb_open idb_list idb_close
decompile disasm func_profile analyze_batch xrefs_to xref_query xrefs_to_field callees find_bytes basic_blocks
find insn_query export_funcs callgraph analyze_function analyze_component trace_data_flow
server_health lookup_funcs int_convert list_funcs func_query list_globals entity_query imports imports_query
idb_save find_regex search_text get_bytes get_int get_string get_global_value patch put_int
add_bookmark set_comments append_comments patch_asm rename define_func define_code undefine force_recompile
set_op_type make_data make_signature make_signature_for_function make_signature_for_range find_xref_signatures
stack_frame declare_stack delete_stack survey_binary declare_type enum_upsert read_struct search_structs
type_query type_inspect set_type type_apply_batch infer_types
""".split())


async def list_tools() -> list[dict]:
    schema = {"type": "object", "properties": {"code": {"type": "string"}}}
    return [{"name": n, "description": n.replace("_", " "), "inputSchema": schema,
             **({"annotations": {"readOnlyHint": True}} if n in (*READ_ONLY, "future_tool") else {})}
            for n in (*(IDA_PRO if "--ida-pro" in sys.argv else PUBLISHED), "future_tool")]


async def call(name: str, args: dict, rctx) -> dict:
    return {"content": [{"type": "text", "text": f"stub {name}"}], "isError": False}


if __name__ == "__main__":
    anyio.run(compat.run_stdio, compat.build_server("stub-ida", "0.0.1", None, list_tools, call))
