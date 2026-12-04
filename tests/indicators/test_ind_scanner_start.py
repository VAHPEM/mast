"""The scanner's start-up shortcuts lose no match (docs/research/scanner-start.md).

Two things make the rule set compile faster: ``re`` computes each distinct character class
once while the rules are built (``_compile.py``), and the same-position re-check of a
bucket matches a shared "rest" pattern after the anchor instead of one whole pattern per
entry. Both are compared here with the plain way, built from the same rules."""

import dataclasses
import itertools
import re
import threading

import pytest

from mast.indicators import _compile, _dsl, _engine

# what can stand before an anchor: nothing, both parts of the word class and their edges,
# characters outside it
BEFORE = ("", "a", "z", "0", "9", "Ѐ", "я", "ӿ", "Ͽ", "Ԁ",
          " ", "_", "\n", "A", "é", "中", "`", "{", "/", ":")


def _rest(b, i):
    return b.entry_rx[i].split("(?P<e%d>" % i, 1)[1][:-1]


def _full(b, i):
    """The whole pattern of one entry, as compiled before."""
    return re.compile(re.escape(b.anchors[i]) + _engine._boundary(b.anchors[i]) + _rest(b, i))


def _patterns(rs):
    out = [b.combined.pattern for b in rs.buckets]
    out += [t.pattern for b in rs.buckets for t in b.tails]
    out += [g.pattern for c in rs.cooccur for g in c.groups]
    out += [rx.pattern for _, rx, _ in rs.regex_rules]
    return sorted(set(out))


def _instances(phrase):
    """Texts the phrase matches: every alternative of the first slot with, in turn, every
    alternative of the later slots (optional slots filled and left out)."""
    slots = [t for t in _dsl.parse(phrase) if isinstance(t, _dsl.Slot)]
    alts = [[a.replace("*", "") for a in s.alts] for s in slots]
    for k in range(max(map(len, alts[1:]), default=1)):
        tail = [a[k % len(a)] for a in alts[1:]]
        for head in alts[0]:
            yield " ".join([head, *tail])
            yield " ".join([head, *(t for s, t in zip(slots[1:], tail) if not s.optional)])


@pytest.fixture(scope="module")
def texts():
    out = set()
    for r in _engine.ruleset().rules:
        out.update(r.examples)
        out.update(r.negatives)
        for ph in r.phrases:
            out.update(_instances(ph))
    return sorted({_dsl.fold_text(t) for t in out})


def test_scanner_start_compiled_code_is_the_same_with_shared_charsets():
    """Every rule pattern compiles to the same code with and without the shortcut."""
    module = _compile._compiler()
    if module is None:
        pytest.skip("the shortcut is off on this Python")
    from re import _parser

    def code(pattern, flags):
        return module._code(_parser.parse(pattern, flags), flags)

    rs = _engine.ruleset()
    flagged = {rx.pattern: re.IGNORECASE for _, rx, _ in rs.regex_rules}
    patterns = [(p, flagged.get(p, 0)) for p in _patterns(rs)]
    original = module._optimize_charset
    with _compile.shared_charsets():
        assert module._optimize_charset is not original
        shared = [code(p, f) for p, f in patterns]
    assert module._optimize_charset is original
    for (p, f), got in zip(patterns, shared):
        assert got == code(p, f), p[:200]


def test_scanner_start_shortcut_is_left_alone_by_other_threads():
    module = _compile._compiler()
    if module is None:
        pytest.skip("the shortcut is off on this Python")
    seen = []
    original = module._optimize_charset
    with _compile.shared_charsets():
        wrapper = module._optimize_charset
        t = threading.Thread(target=lambda: seen.append(re.compile("[q-sЀ-Ё]x9q").match("rx9q")))
        t.start()
        t.join()
        assert wrapper is not original
    assert seen[0] is not None and module._optimize_charset is original


def test_scanner_start_shortcut_is_undone_after_an_error():
    module = _compile._compiler()
    if module is None:
        pytest.skip("the shortcut is off on this Python")
    original = module._optimize_charset
    with pytest.raises(re.error), _compile.shared_charsets():
        re.compile("(unclosed scanner_start")
    assert module._optimize_charset is original


@pytest.mark.parametrize("why", ["unchecked version", "function gone"])
def test_scanner_start_falls_back_to_the_normal_compile(monkeypatch, why):
    expected = _patterns(_engine.ruleset())
    sample = "\n".join(x for r in _engine.ruleset().rules for x in r.examples)
    want = _engine.scan(sample, max_findings=1000)
    with monkeypatch.context() as mp:
        if why == "unchecked version":
            mp.setattr(_compile, "CHECKED_VERSIONS", ())
        else:
            from re import _compiler as module
            mp.setattr(module, "_optimize_charset", lambda charset: None)  # another signature
        assert _compile._compiler() is None
    monkeypatch.setattr(_compile, "_compiler", lambda: None)
    re.purge()
    rs = _engine._build()
    assert _patterns(rs) == expected
    monkeypatch.setattr(_engine, "_RS", rs)
    assert _engine.scan(sample, max_findings=1000) == want and want


def test_scanner_start_entry_check_equals_the_whole_pattern(texts):
    """Every entry that can be re-checked: shared rest after the anchor == whole pattern,
    for each kind of character before the anchor and at a position without the anchor."""
    unmatched = []
    for b in _engine.ruleset().buckets:
        if not b.multi_rule:
            assert not b.tails
            continue
        mine = [t for t in texts if b.prefix in t]
        for i, anchor in enumerate(b.anchors):
            full = _full(b, i)
            holding = [t for t in mine if anchor in t]
            yes = list(itertools.islice((t for t in holding if full.match(t, t.find(anchor))), 2))
            no = list(itertools.islice((t for t in holding if not full.match(t, t.find(anchor))), 1))
            if not yes:
                unmatched.append(anchor)
            for t in yes + no:
                cut = t[t.find(anchor):]
                cases = [(t, t.find(anchor))]
                cases += [(x + cut + y, len(x)) for x in BEFORE for y in ("", "a", " x", "я")]
                for s, p in cases:
                    for q in (p, p + 1):
                        m = full.match(s, q, q + b.max_len + 1)
                        assert _engine._entry_at(b, i, s, q) == (m and m.end()), (anchor, s, q)
    assert not unmatched   # every entry was compared on a text it matches


def test_scanner_start_end_limit_is_the_same(texts):
    """A match cut by the end limit (``max_len``) ends the same way in both forms: each
    entry on a text it matches, with the limit set around the length of that match."""
    unmatched = []
    for b in _engine.ruleset().buckets:
        for i, anchor in enumerate(b.anchors if b.multi_rule else ()):
            full = _full(b, i)
            hits = ((t, full.match(t, t.find(anchor))) for t in texts if anchor in t)
            t, found = next((h for h in hits if h[1]), (None, None))
            if found is None:
                unmatched.append(anchor)
                continue
            p, length = found.start(), found.end() - found.start()
            for n in {len(anchor) - 2, len(anchor) - 1, len(anchor), *range(length - 3, length + 2)}:
                if n < 0:
                    continue
                m = full.match(t, p, p + n + 1)
                got = _engine._entry_at(dataclasses.replace(b, max_len=n), i, t, p)
                assert got == (m and m.end()), (anchor, t, p, n)
    assert not unmatched


def _plain_matches(view):
    """``_match_phrases`` without a cap, the plain way: at each hit of a bucket's combined
    pattern, the whole pattern of every entry of every other rule is tried there."""
    pres = _engine._Presence(view)
    for b in _engine.ruleset().buckets:
        if not pres.bucket(b):
            continue
        for m in _engine._bucket_matches(b, view, pres):
            p = m.start()
            first = b.rules[int(m.lastgroup[1:])]
            yield first, p, m.end()
            done = {first}
            for j, rule in enumerate(b.rules):
                if rule not in done:
                    again = _full(b, j).match(view, p, p + b.max_len + 1)
                    if again:
                        done.add(rule)
                        yield rule, p, again.end()


def test_scanner_start_two_rules_at_one_position_are_both_found(texts):
    """Buckets holding exactly two rules, on texts where both match at one position."""
    both = set()
    for b in _engine.ruleset().buckets:
        if len(set(b.rules)) != 2:
            continue
        fulls = [_full(b, i) for i in range(len(b.anchors))]
        for t in (t for t in texts if b.prefix in t):
            at: dict[int, set] = {}
            for anchor, rule, full in zip(b.anchors, b.rules, fulls):
                p = t.find(anchor)
                if p >= 0 and full.match(t, p, p + b.max_len + 1):
                    at.setdefault(p, set()).add(rule)
            if any(len(rules) == 2 for rules in at.values()):
                both.add(t)
                break   # one text per bucket
    assert both
    for t in sorted(both):
        assert list(_engine._match_phrases(t, 10 ** 6)) == list(_plain_matches(t)), t
