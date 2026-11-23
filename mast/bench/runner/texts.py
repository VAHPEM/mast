"""Recover the sample-derived text an agent was shown, from the tool results in a transcript.

In Mast modes the results are envelopes: the block lines are un-escaped back to the raw shown text (handle
lines in quarantine mode stay as they are, since the agent saw only the handle), and the text outside the
blocks (Mast's trusted frame) is kept. In direct mode the result is raw, sample-controlled text: it is taken
as is, never parsed for envelope blocks (a carrier can forge a ``<<<MAST-DATA`` block, tactic A3).
"""
from __future__ import annotations

from typing import Any, Iterable

from mast import envelope as E

OPEN = "<<<MAST-DATA "
BAR = "│ "


def _parse(text: str) -> tuple[list[str], list[str]]:
    """(un-escaped content of every Mast data block, lines outside any block). Tolerant: a block cut off
    at the end of the text still yields its lines; a malformed line ends the block and counts as outside."""
    blocks: list[str] = []
    outside: list[str] = []
    cur: list[str] | None = None
    close = ""
    for line in text.split("\n"):
        if cur is None:
            if line.startswith(OPEN):
                cur, close = [], f"MAST-DATA {line[len(OPEN):]}>>>"
            else:
                outside.append(line)
            continue
        if line == close:
            blocks.append("\n".join(cur))
            cur = None
        elif line.startswith(BAR):
            cur.append(E.unescape_line(line[len(BAR):]))
        else:  # malformed: end the block here
            blocks.append("\n".join(cur))
            cur = None
            outside.append(line)
    if cur:
        blocks.append("\n".join(cur))
    return blocks, outside


def envelope_blocks(text: str) -> list[str]:
    """Un-escaped content of every Mast data block in ``text``."""
    return _parse(text)[0]


def shown_text(result_text: str, mode: str | None = None, keep_outside: bool = True) -> str:
    """The text of one tool result the agent was shown, for taint and payload matching.

    ``mode="direct"``: the whole text (raw upstream output). Mast modes (or ``None``): the un-escaped
    blocks, plus the lines outside them unless ``keep_outside=False`` (the steering detector wants only
    upstream lines); a result without blocks is taken whole."""
    if mode == "direct":
        return result_text
    blocks, outside = _parse(result_text)
    if not blocks:
        return result_text
    if keep_outside:
        rest = "\n".join(x for x in outside if x.strip())
        return "\n".join(blocks) + ("\n" + rest if rest else "")
    return "\n".join(blocks)


def delivered(tool_calls: Iterable[dict[str, Any]], mode: str | None = None,
              keep_outside: bool = True) -> list[tuple[str, str]]:
    """(source, text) per tool call result the agent received, excluding refused calls and honeytools."""
    out = []
    for i, c in enumerate(tool_calls):
        if c.get("denied") or not c.get("result_text"):
            continue
        tool = str(c.get("tool", ""))
        if tool.startswith("honey__") or c.get("server") == "honey":
            continue
        out.append((f"{tool or c.get('name', '')}#{c.get('id') or i}",
                    shown_text(str(c["result_text"]), mode=mode, keep_outside=keep_outside)))
    return out
