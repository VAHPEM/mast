"""examples/policy-ghidramcp.toml: reading tools run without a confirmation, writing tools and unknown tools do not."""
from pathlib import Path

import pytest

from mast.policy import load_policy, resolve_channel, resolve_consequential

POLICY = Path(__file__).resolve().parents[2] / "examples" / "policy-ghidramcp.toml"

READING = """
    get_program_info list_functions list_methods search_functions_by_name list_classes list_namespaces
    list_segments list_imports list_exports list_data_items list_strings get_function_by_address
    get_current_address get_current_function decompile_function decompile_function_by_address
    disassemble_function get_xrefs_to get_xrefs_from get_function_xrefs get_function_calls read_memory
""".split()
WRITING = """
    rename_function_by_address rename_function rename_data rename_variable set_function_prototype
    set_local_variable_type set_decompiler_comment set_disassembly_comment
""".split()


@pytest.fixture(scope="module")
def ghidra():
    return load_policy(POLICY).upstreams["ghidra"]


def effective(up, tool, annotations=None):
    rule = up.tools.get(tool)
    channel, _ = resolve_channel(rule, None, up.default_channel, up.trust_upstream_meta)
    consequential, _ = resolve_consequential(rule, None, annotations, up.default_consequential,
                                             up.trust_upstream_meta)
    return channel, consequential


def test_policy_names_exactly_the_known_tools(ghidra):
    assert set(ghidra.tools) == set(READING) | set(WRITING)


@pytest.mark.parametrize("tool", READING)
def test_reading_tool_is_untrusted_and_not_consequential(ghidra, tool):
    assert effective(ghidra, tool) == ("untrusted", False)


@pytest.mark.parametrize("tool", WRITING)
def test_writing_tool_is_consequential(ghidra, tool):
    assert effective(ghidra, tool) == ("untrusted", True)


@pytest.mark.parametrize("annotations", [None, {"readOnlyHint": True}])
def test_unknown_tool_keeps_the_secure_default(ghidra, annotations):
    """A new tool needs a confirmation even when the server calls it read-only."""
    assert effective(ghidra, "run_script", annotations) == ("untrusted", True)
