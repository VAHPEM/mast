"""Faster compilation of the rule patterns (docs/research/scanner-start.md).

The rule set repeats a few character classes tens of thousands of times, and CPython's
``re`` compiler works out the bitmap of each occurrence again (about 60 us for the word
class, which reaches above U+00FF). That step is a pure function of its arguments, so
while the rules are built its results are remembered. The compiled patterns are the
same as without it.

This uses a private function. On a CPython version it was not checked on, or when the
function is not there or does not look as expected, nothing is changed and ``re``
compiles as usual, only slower."""

from __future__ import annotations

import contextlib
import sys
import threading

CHECKED_VERSIONS = ((3, 11), (3, 12), (3, 13), (3, 14))
_LOCK = threading.Lock()


def _compiler():
    """The ``re`` compiler module when its charset step can be wrapped, else None."""
    if sys.implementation.name != "cpython" or sys.version_info[:2] not in CHECKED_VERSIONS:
        return None
    try:
        from re import _compiler as module
        code = module._optimize_charset.__code__
    except (ImportError, AttributeError):
        return None
    names = code.co_varnames[:code.co_argcount]
    return module if names == ("charset", "iscased", "fixup", "fixes") else None


@contextlib.contextmanager
def shared_charsets():
    """Within the block, ``re.compile`` calls of this thread compute each distinct
    character class once. Other threads that compile meanwhile are passed through; a
    second block entered while one is active does not wait for it but compiles as usual
    (it finds the wrapper in place of the function): same results, only slower."""
    module = _compiler()
    if module is None:
        yield
        return
    with _LOCK:
        original = module._optimize_charset
        owner = threading.get_ident()
        memo: dict = {}

        def remembered(charset, *args):
            if threading.get_ident() != owner:
                return original(charset, *args)
            try:
                # the other arguments are functions and a table of the re module itself
                key = (tuple(charset), *map(id, args))
                hit = memo.get(key)
            except TypeError:   # an item that cannot be a key: compute as usual
                return original(charset, *args)
            if hit is None:
                # the arguments are kept so that their ids stay theirs
                hit = memo[key] = (original(charset, *args), args)
            return hit[0]

        module._optimize_charset = remembered
        try:
            yield
        finally:
            module._optimize_charset = original
