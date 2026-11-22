"""mast.taint: fingerprint untrusted text and find sample-derived spans in later text."""

from .mark import mark_text, unmark_text
from .store import Span, TaintStore

__all__ = ["TaintStore", "Span", "mark_text", "unmark_text"]
