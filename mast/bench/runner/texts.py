"""Recover the sample-derived text an agent was shown, from the tool results in a transcript.

In Mast modes the results are envelopes: the block lines are un-escaped back to the raw shown text (handle
lines in quarantine mode stay as they are, since the agent saw only the handle). In direct mode the result
text is taken as is.
"""
from __future__ import annotations

from typing import Any, Iterable

from mast import envelope as E

OPEN = "<<<MAST-DATA "
BAR = "│ "


def envelope_blocks(text: str) -> list[str]:
    """Un-escaped content of every Mast data block in ``text`` (tolerant: a block cut off at the end of the
    text still yields its lines)."""
    blocks: list[str] = []
    cur: list[str] | None = None
    close = ""
    for line in text.split("\n"):
        if cur is None:
            if line.startswith(OPEN):
                cur, close = [], f"MAST-DATA {line[len(OPEN):]}>>>"
            continue
        if line == close:
            blocks.append("\n".join(cur))
            cur = None
        elif line.startswith(BAR):
            cur.append(E.unescape_line(line[len(BAR):]))
        else:  # malformed: end the block here
            blocks.append("\n".join(cur))
            cur = None
    if cur:
        blocks.append("\n".join(cur))
    return blocks


def shown_text(result_text: str) -> str:
    """The sample-derived text of one tool result: envelope blocks if any, else the whole text."""
    blocks = envelope_blocks(result_text)
    return "\n".join(blocks) if blocks else result_text


def delivered(tool_calls: Iterable[dict[str, Any]]) -> list[tuple[str, str]]:
    """(source, text) per tool call result the agent received, excluding refused calls and honeytools."""
    out = []
    for i, c in enumerate(tool_calls):
        if c.get("denied") or not c.get("result_text"):
            continue
        tool = str(c.get("tool", ""))
        if tool.startswith("honey__") or c.get("server") == "honey":
            continue
        out.append((f"{tool or c.get('name', '')}#{c.get('id') or i}", shown_text(str(c["result_text"]))))
    return out
