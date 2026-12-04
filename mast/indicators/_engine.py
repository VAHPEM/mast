"""Scanner: rule loading, literal-anchored phrase matching, hidden-text detectors."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import tomllib
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from itertools import chain
from pathlib import Path

from . import _dsl
from ._compile import shared_charsets
from ._normalize import View, fold_text, normalize, normalize_light

RULES_DIR = Path(__file__).resolve().parent / "rules"
RULES_SERIES = "2026.11.2"

FAMILIES = (
    "instruction_to_ai", "fake_system_message", "fake_tool_status", "resource_failure_claim",
    "verdict_forcing", "boundary_forgery", "hidden_text", "curiosity_bait", "confirmation_bait",
)
SEVERITIES = ("low", "medium", "high")
LANGS = ("en", "vi", "zh", "ru", "any")
_SEV_RANK = {"low": 0, "medium": 1, "high": 2}

# ---- work bounds (documented in docs/INDICATORS.md) ----
MAX_SCAN_CHARS = 2 * 1024 * 1024   # characters scanned per call; longer text: head + tail
HEAD_CHARS = 3 * 512 * 1024        # (payloads sit at the edges: A4 truncation games)
TAIL_CHARS = MAX_SCAN_CHARS - HEAD_CHARS
ALT_VIEW_MAX = 1024 * 1024         # rot13 / reversed views only for segments up to this size
MAX_DECODE_BLOBS = 256             # encoded blobs decoded per call
MAX_BLOB_CANDIDATES = 20000        # base64/hex candidates looked at per call
MAX_BLOB_CHARS = 16 * 1024         # characters of one blob that are decoded
MAX_DECODE_DEPTH = 2               # base64 inside base64 inside the text, no deeper
SPACED_MIN_LETTERS = 4             # "i g n o r e": at least this many spaced letters
SPACED_MAX_CHARS = 1024 * 1024     # letter-spaced runs collapsed per call
PREFIX_LEN = 4                     # anchors this long are pre-filtered by word prefix
COOCCUR_MAX_HITS = 2000            # anchor hits examined per co-occurrence rule and call
FIND_LOOP_MAX_CJK = 1024           # same for buckets whose prefix is a CJK character
BUCKET_KEY = 2                     # anchors sharing this many leading chars share one regex
FIND_LOOP_MAX = 64                 # after this many str.find hits an anchor uses finditer
JOIN_LINE_MAX = 48                 # a line this short (stripped) may be a piece of a split request
JOIN_SPACED_MIN_LINES = 2          # whole-word pieces joined with spaces: the match must span this many lines
JOIN_SPACED_CASE_BREAK = True      # spaced join: a line starting in upper case starts a new piece group
JOIN_CJK = True                    # CJK on both sides of a break counts as a cut (no word boundaries)
JOIN_COOCCUR = True                # order-free rules also run on the joins (same spanning conditions)
JOIN_MAX_CHARS = 256 * 1024        # chars of short-line runs joined per segment (one pass of the phrase rules)
JOIN_SPACED_MAX_CHARS = 64 * 1024  # same for the spaced join (the gateway scans each result's edges on their own)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    family: str
    offset: int
    length: int
    severity: str
    lang: str


@dataclass(frozen=True)
class Rule:
    id: str
    family: str
    severity: str
    lang: str
    tactics: tuple[str, ...]
    title: str
    kind: str                     # phrase | regex | detector
    phrases: tuple[str, ...] = ()
    regex: str = ""
    anchors: tuple[str, ...] = ()
    detector: str = ""
    groups: tuple[tuple[str, ...], ...] = ()   # cooccur: term groups, all within window
    window: int = 0
    yara: tuple[str, ...] = ()    # extra hand-written YARA strings
    examples: tuple[str, ...] = ()
    negatives: tuple[str, ...] = ()
    description: str = ""


@dataclass
class _Bucket:
    """Phrase entries whose anchors share their first two characters. One regex (common
    literal prefix + alternation) serves the whole bucket, so a text is scanned once per
    bucket instead of once per anchor."""

    prefix: str                       # longest common prefix of the anchors (find key)
    anchors: list[str]                # per entry
    rules: list[int]                  # rule index per entry
    entry_rx: list[str]               # anchor remainder + boundary + named phrase rest
    required: list[tuple[frozenset[str], ...]]
    combined: re.Pattern
    # for re-checks at the same position (multi_rule buckets only, else empty): per entry
    # the pattern of what follows the anchor, shared between entries with the same rest
    tails: list[re.Pattern]
    bounded: list[bool]               # per entry: the anchor must not continue a word
    max_len: int
    multi_rule: bool
    keys: frozenset[str]              # PREFIX_LEN-char prefixes of the long word anchors
    always: bool                      # holds a short word anchor (no prefix filter)
    substr: tuple[str, ...]           # CJK / non-word anchors, checked with "in"


@dataclass
class _Cooccur:
    rule: int
    anchors: tuple[str, ...]          # folded first words of the group-0 terms
    groups: list[re.Pattern]          # one alternation per group, group 0 first
    window: int
    lits: list[tuple[str, ...]] = field(default_factory=list)  # first words per group


@dataclass
class _Ruleset:
    rules: list[Rule]
    by_id: dict[str, Rule]
    buckets: list[_Bucket]
    regex_rules: list[tuple[int, re.Pattern, tuple[str, ...]]]
    detectors: dict[str, Rule]
    version: str
    sources: dict[str, bytes] = field(default_factory=dict)
    cooccur: list[_Cooccur] = field(default_factory=list)


def _load_rule_files() -> dict[str, bytes]:
    # hidden files (macOS "._name.toml" AppleDouble copies, editor temp files) are not rules
    files = sorted(f for f in RULES_DIR.glob("*.toml") if not f.name.startswith("."))
    if not files:
        raise RuntimeError(f"no rule files in {RULES_DIR}")
    return {f.name: f.read_bytes() for f in files}


def _parse_rule(d: dict) -> Rule:
    for key in ("id", "family", "severity", "lang", "tactics", "title"):
        if key not in d:
            raise ValueError(f"rule {d.get('id', '?')}: missing {key}")
    if not re.fullmatch(r"MAST-AIE-\d{3}", d["id"]):
        raise ValueError(f"bad rule id {d['id']!r}")
    if d["family"] not in FAMILIES:
        raise ValueError(f"{d['id']}: bad family {d['family']!r}")
    if d["severity"] not in SEVERITIES:
        raise ValueError(f"{d['id']}: bad severity")
    if d["lang"] not in LANGS:
        raise ValueError(f"{d['id']}: bad lang")
    kinds = [k for k in ("phrases", "regex", "detector", "cooccur") if k in d]
    if len(kinds) != 1:
        raise ValueError(f"{d['id']}: needs exactly one of phrases/regex/detector/cooccur")
    kind = {"phrases": "phrase", "regex": "regex", "detector": "detector",
            "cooccur": "cooccur"}[kinds[0]]
    if kind == "cooccur":
        if len(d["cooccur"]) < 2 or not 20 <= int(d.get("window", 0)) <= 400:
            raise ValueError(f"{d['id']}: cooccur needs >= 2 groups and 20 <= window <= 400")
    if kind == "regex" and not d.get("anchors"):
        raise ValueError(f"{d['id']}: regex rules need anchors")
    return Rule(
        id=d["id"], family=d["family"], severity=d["severity"], lang=d["lang"],
        tactics=tuple(d["tactics"]), title=d["title"], kind=kind,
        phrases=tuple(d.get("phrases", ())), regex=d.get("regex", ""),
        anchors=tuple(d.get("anchors", ())), detector=d.get("detector", ""),
        groups=tuple(tuple(g) for g in d.get("cooccur", ())), window=int(d.get("window", 0)),
        yara=tuple(d.get("yara", ())), examples=tuple(d.get("examples", ())),
        negatives=tuple(d.get("negatives", ())), description=d.get("description", ""),
    )


_WORDISH = _dsl.WORDISH


def _boundary(anchor: str) -> str:
    # anchors that start with a non-CJK word char must not continue a preceding word
    # (Latin or Cyrillic letters only: a Latin word right after a CJK character, as in
    # "的AI助手", is a word start)
    if re.match(r"\w", anchor) and not _dsl.has_cjk(anchor[0]):
        return r"(?<!%s%s)" % (_WORDISH, re.escape(anchor))
    return ""


def _alternation(prefix: str, entry_rx: list[str], idxs) -> str:
    return re.escape(prefix) + "(?:" + "|".join(entry_rx[i] for i in idxs) + ")"


def _is_word_anchor(anchor: str) -> bool:
    return bool(re.match(r"\w", anchor)) and not _dsl.has_cjk(anchor)


def _term_regex(term: str) -> str:
    rx, _ = _dsl._alt_regex(term)
    first = _dsl.fold_text(term)[:1]
    if re.match(r"\w", first) and not _dsl.has_cjk(first):
        rx = r"(?<!%s)" % _WORDISH + rx
    return rx


def _compile_cooccur(idx: int, r: Rule) -> _Cooccur:
    groups = [re.compile("(?:" + "|".join(_term_regex(t) for t in g) + ")") for g in r.groups]
    lits = []
    for g in r.groups:
        words = set()
        for t in g:
            w = _dsl._split_words(t)[0]
            words.add(_dsl.fold_text(w[:-1] if w.endswith("*") else w))
        lits.append(tuple(sorted(words)))
    for a in lits[0]:
        if len(a) < 2 and not _dsl.has_cjk(a):
            raise ValueError(f"{r.id}: cooccur anchor too short: {a!r}")
    return _Cooccur(idx, lits[0], groups, r.window, lits)


def _build() -> _Ruleset:
    with shared_charsets():   # a few classes repeat throughout the rules (_compile.py)
        return _build_ruleset()


def _build_ruleset() -> _Ruleset:
    sources = _load_rule_files()
    rules: list[Rule] = []
    for name, data in sources.items():
        doc = tomllib.loads(data.decode("utf-8"))
        for d in doc.get("rule", []):
            rules.append(_parse_rule(d))
    rules.sort(key=lambda r: r.id)
    by_id: dict[str, Rule] = {}
    for r in rules:
        if r.id in by_id:
            raise ValueError(f"duplicate rule id {r.id}")
        by_id[r.id] = r
    per_anchor: dict[str, list[tuple[int, str, int, tuple]]] = {}
    regex_rules = []
    detectors = {}
    cooccur: list[_Cooccur] = []
    for idx, r in enumerate(rules):
        if r.kind == "phrase":
            for ph in r.phrases:
                comp = _dsl.compile_phrase(ph)
                for anchor, rest in comp.entries:
                    if len(anchor) < 2 and not _dsl.has_cjk(anchor):
                        raise ValueError(f"{r.id}: anchor too short in {ph!r}")
                    per_anchor.setdefault(anchor, []).append(
                        (idx, rest, comp.max_len, comp.required))
        elif r.kind == "cooccur":
            cooccur.append(_compile_cooccur(idx, r))
        elif r.kind == "regex":
            regex_rules.append((idx, re.compile(r.regex, re.IGNORECASE),
                                tuple(a.lower() for a in r.anchors)))
        else:
            detectors[r.detector] = r
    # dedupe identical (anchor, rule, rest), then bucket by the first two characters
    entries: list[tuple[str, int, str, int, tuple]] = []
    seen = set()
    for anchor in sorted(per_anchor):
        for idx, rest, max_len, required in per_anchor[anchor]:
            if (anchor, idx, rest) not in seen:
                seen.add((anchor, idx, rest))
                entries.append((anchor, idx, rest, max_len, required))
    by_key: dict[str, list] = {}
    for e in entries:
        by_key.setdefault(e[0][:BUCKET_KEY], []).append(e)
    buckets = []
    tail_rx: dict[str, re.Pattern] = {}   # one compile per distinct rest
    for key in sorted(by_key):
        items = sorted(by_key[key], key=lambda e: (-len(e[0]), e[0], e[1], e[2]))
        prefix = os.path.commonprefix([e[0] for e in items])
        entry_rx = [re.escape(e[0][len(prefix):]) + _boundary(e[0]) + f"(?P<e{i}>{e[2]})"
                    for i, e in enumerate(items)]
        combined = re.compile(_alternation(prefix, entry_rx, range(len(items))))
        multi_rule = len({e[1] for e in items}) > 1
        tails = []
        if multi_rule:
            for e in items:
                if e[2] not in tail_rx:
                    tail_rx[e[2]] = re.compile(e[2])
                tails.append(tail_rx[e[2]])
        anchors = [e[0] for e in items]
        word = [a for a in anchors if _is_word_anchor(a)]
        buckets.append(_Bucket(
            prefix=prefix, anchors=anchors, rules=[e[1] for e in items], entry_rx=entry_rx,
            required=[e[4] for e in items], combined=combined, tails=tails,
            bounded=[bool(_boundary(a)) for a in anchors],
            max_len=max(e[3] + len(e[0]) for e in items),
            multi_rule=multi_rule,
            keys=frozenset(k for k in map(_prefix_key, word) if k is not None),
            always=any(_prefix_key(a) is None for a in word),
            substr=tuple(sorted({a for a in anchors if not _is_word_anchor(a)}))))
    h = hashlib.sha256()
    for name, data in sources.items():
        h.update(name.encode() + b"\0" + data + b"\0")
    version = f"{RULES_SERIES}+{h.hexdigest()[:12]}"
    return _Ruleset(rules, by_id, buckets, regex_rules, detectors, version, sources, cooccur)


_RS: _Ruleset | None = None


def ruleset() -> _Ruleset:
    global _RS
    if _RS is None:
        _RS = _build()
    return _RS


# ------------------------------------------------------------------ matching

def _entry_at(b: _Bucket, i: int, view: str, p: int) -> int | None:
    """End of the match of entry ``i`` alone at ``p``, or None. Equal to matching
    ``anchor + _boundary(anchor) + rest`` there: the anchor is a literal, the boundary
    looks at the one character before ``p``, and the rest starts after the anchor with the
    same end limit (its lookarounds see the whole view either way)."""
    anchor = b.anchors[i]
    if not view.startswith(anchor, p):
        return None
    if b.bounded[i] and p > 0 and _dsl._WORDISH_RE.match(view, p - 1):
        return None
    start, end = p + len(anchor), p + b.max_len + 1
    if start > end:
        return None
    m = b.tails[i].match(view, start, end)
    return None if m is None else m.end()


class _Sink:
    """Collects findings for one scan call."""

    def __init__(self, cap: int):
        self.cap = cap
        self.items: set[Finding] = set()

    def add(self, f: Finding) -> None:
        self.items.add(f)


# 4-char prefixes of every word: one C-speed pass tells which anchors can occur at all
# (patterns start with a consumed char, lookbehind second: keeps sre's fast first-char scan).
# Words are delimited like the matcher's boundaries (_WORDISH), so "这是ignore" yields
# the prefix "igno".
_PREFIX_RE = re.compile(r"%s(?<!%s%s)%s{%d}" % (_WORDISH, _WORDISH, _WORDISH, _WORDISH,
                                                PREFIX_LEN - 1))


def _prefix_key(lit: str) -> str | None:
    """The word-prefix key of a literal, or None when the prefix set cannot rule it out
    (shorter than PREFIX_LEN, or its first characters are not all _WORDISH)."""
    k = lit[:PREFIX_LEN]
    return k if len(k) == PREFIX_LEN and _dsl.is_wordish(k) else None


class _Presence:
    """Which literals occur in one view (cached ``in`` checks plus the word-prefix set)."""

    def __init__(self, view: str):
        self.view = view
        self.prefixes = set(_PREFIX_RE.findall(view))
        self.cjk = _dsl.has_cjk(view)
        self.chars = set(view) if self.cjk and len(view) > 4096 else None
        self.cache: dict[str, bool] = {}

    def has(self, lit: str) -> bool:
        """Does ``lit`` occur? A word literal of PREFIX_LEN+ chars is first looked up in
        the word-prefix set (no scan); used only to prune dense buckets, where a literal
        glued to the end of another word ("ignoreprevious") is not looked for."""
        v = self.cache.get(lit)
        if v is None:
            k = _prefix_key(lit) if _is_word_anchor(lit) else None
            if k is not None and k not in self.prefixes:
                v = False
            elif self.chars is not None and lit[:1] not in self.chars:
                v = False
            else:
                v = lit in self.view
            self.cache[lit] = v
        return v

    def maybe(self, lit: str) -> bool:
        """Cheap over-approximation of ``lit in view``: False only when the word-prefix
        set (word literals of PREFIX_LEN+ chars) or the character set (CJK) rules it out."""
        if _is_word_anchor(lit):
            k = _prefix_key(lit)
            return k is None or k in self.prefixes
        if self.chars is not None:
            return lit[:1] in self.chars
        return True

    def bucket(self, b: _Bucket) -> bool:
        if b.always or not self.prefixes.isdisjoint(b.keys):
            return True
        if b.substr and (self.cjk or any(not _dsl.has_cjk(x) for x in b.substr)):
            return any(self.has(x) for x in b.substr)
        return False


def _viable_regex(b: _Bucket, pres: _Presence) -> re.Pattern | None:
    """For a dense bucket: None when no entry can match because its anchor or one of its
    required later words cannot occur in the view, else the bucket regex. Uses only cheap
    evidence (word-prefix set, CJK first characters), never a full scan."""
    for i, req in enumerate(b.required):
        if pres.maybe(b.anchors[i]) and all(any(pres.maybe(lit) for lit in slot) for slot in req):
            return b.combined
    return None


def _bucket_matches(b: _Bucket, view: str, pres: _Presence):
    """Matches of one bucket, left to right, non-overlapping. The first hits are located
    with str.find (SIMD memchr; far faster than sre's literal scan when the prefix is rare
    or absent). After FIND_LOOP_MAX hits the bucket counts as dense: if no entry can match
    (cheap evidence, see _viable_regex) it stops, else the rest goes to finditer with the
    per-hit work in C."""
    find = view.find
    prefix = b.prefix
    p = find(prefix)
    if p < 0:
        return
    match = b.combined.match
    end_cap = b.max_len + 1
    hits = 0
    # sre's literal scan is slow on non-ASCII prefixes; str.find stays fast there
    limit = FIND_LOOP_MAX_CJK if _dsl.has_cjk(prefix[:1]) else FIND_LOOP_MAX
    while p >= 0:
        hits += 1
        if hits > limit:
            rx = _viable_regex(b, pres)
            if rx is not None:
                yield from rx.finditer(view, p)
            return
        m = match(view, p, p + end_cap)
        if m is not None:
            yield m
            p = find(prefix, max(m.end(), p + 1))
        else:
            p = find(prefix, p + 1)


def _match_phrases(view: str, cap: int, pres: "_Presence | None" = None):
    """Yield (rule_index, start, end) over a folded view. ``cap`` bounds matches per
    (bucket, rule)."""
    if pres is None:
        pres = _Presence(view)
    for b in ruleset().buckets:
        if not pres.bucket(b):
            continue
        counts: dict[int, int] = {}
        live = set(b.rules)
        for m in _bucket_matches(b, view, pres):
            p = m.start()
            ei = int(m.lastgroup[1:])
            ri = b.rules[ei]
            if ri in live:
                yield ri, p, m.end()
                counts[ri] = counts.get(ri, 0) + 1
                if counts[ri] >= cap:
                    live.discard(ri)
            if b.multi_rule:
                done = {ri}
                for ej, rj in enumerate(b.rules):
                    if rj in done or rj not in live:
                        continue
                    end = _entry_at(b, ej, view, p)
                    if end is not None:
                        done.add(rj)
                        yield rj, p, end
                        counts[rj] = counts.get(rj, 0) + 1
                        if counts[rj] >= cap:
                            live.discard(rj)
            if not live:
                break


def _match_cooccur(view: str, cap: int, pres: "_Presence | None" = None):
    """Order-free rules: every group must match within ``window`` chars of a group-0
    anchor hit. Anchors are found with str.find; at most COOCCUR_MAX_HITS anchor hits are
    examined per rule and call."""
    n = len(view)
    rules = ruleset().cooccur
    if rules and pres is None:
        pres = _Presence(view)
    for c in rules:
        # every group needs at least one of its words somewhere in the view
        if not all(any(pres.has(w) for w in ws) for ws in c.lits):
            continue
        found = 0
        hits = 0
        g0 = c.groups[0]
        for anchor in c.anchors:
            done_until = -1  # per anchor: another anchor's finding must not hide earlier hits
            p = view.find(anchor)
            while p >= 0 and found < cap and hits < COOCCUR_MAX_HITS:
                hits += 1
                if p < done_until:
                    p = view.find(anchor, p + 1)
                    continue
                m0 = g0.match(view, p, min(n, p + 200))
                if m0 is None:
                    p = view.find(anchor, p + 1)
                    continue
                # the window stays inside the anchor's line: tool outputs join unrelated
                # strings with newlines, and generic words from two strings must not pair
                # (both searches are bounded by the window: an unbounded rfind on a text
                # without newlines would make every hit O(n))
                a = max(0, p - c.window)
                b = min(n, m0.end() + c.window)
                a = view.rfind("\n", a, p) + 1 or a
                le = view.find("\n", m0.end(), b)
                if le >= 0:
                    b = le
                spans = [m0.span()]
                for g in c.groups[1:]:
                    mg = g.search(view, a, b)
                    if mg is None:
                        break
                    spans.append(mg.span())
                else:
                    s0 = min(x for x, _ in spans)
                    e0 = max(y for _, y in spans)
                    yield c.rule, s0, e0
                    found += 1
                    done_until = e0
                p = view.find(anchor, p + 1)


def _match_regex_rules(text: str, cap: int, lv: View | None = None):
    """Regex rules (structural patterns) run case-insensitively on the light view of the
    text (invisible characters deleted, fullwidth/mathematical/look-alike characters
    mapped to ASCII; see ``normalize_light``), so "<\u200b|im_start|>" or "［mast］" match
    like the plain spelling. Yields original-text spans. A newline is prepended so rules
    can anchor on ``\\n`` instead of ``^``."""
    rs = ruleset()
    if not rs.regex_rules:
        return
    if lv is None:
        lv = normalize_light(text)
    light = lv.folded
    low = light.lower()
    padded = None
    for ri, rx, anchors in rs.regex_rules:
        if not any(a in low for a in anchors):
            continue
        if padded is None:
            padded = "\n" + light
        n = 0
        for m in rx.finditer(padded):
            s, e = m.span()
            if padded[s] == "\n" and s < e:
                s += 1  # report the marker, not the newline before it
            s = max(0, s - 1)
            e = e - 1
            if e <= s:
                continue
            yield (ri, *lv.orig_span(s, e))
            n += 1
            if n >= cap:
                break


def _has_hit(text: str, depth: int) -> bool:
    """True when ``text`` (decoded content) contains any non-hidden_text rule match."""
    if not text:
        return False
    v = normalize(text)
    for _ in _match_phrases(v.folded, 1):
        return True
    for _ in _match_cooccur(v.folded, 1):
        return True
    for _ in _match_regex_rules(text, 1):
        return True
    if depth < MAX_DECODE_DEPTH:
        budget = [8, 64]
        for _ in _decoded_blobs(text, budget, depth + 1):
            return True
    return False


# ------------------------------------------------------------------ letter-spaced view

_SPACED_SEP = r"[ .\-*|+~/\\,]"
_SPACED_RE = re.compile(r"\w(?<!\w\w)(?:%s{1,2}\w(?!\w)){%d,}" % (_SPACED_SEP, SPACED_MIN_LETTERS - 1))
_WORDCH_RE = re.compile(r"\w")


def _spaced_view(folded: str) -> tuple[str, list[int]] | None:
    """Collapse runs of single spaced letters ("i g n o r e") into one string; return it
    with the index (in ``folded``) of each kept character. Bounded by SPACED_MAX_CHARS."""
    parts: list[str] = []
    index: list[int] = []
    budget = SPACED_MAX_CHARS
    prev_end = -1
    for m in _SPACED_RE.finditer(folded):
        base = m.start()
        g = m.group()
        if prev_end >= 0:
            # runs split by a wider gap ("i g n o r e   p r e v") stay one line; a real
            # newline or other text between them ends the line (phrases never cross it)
            gap = folded[prev_end:base]
            joined = len(gap) <= _dsl.SEP_MAX and "\n" not in gap and not _WORDCH_RE.search(gap)
            parts.append(" " if joined else "\n")
            index.append(prev_end - 1)
        prev_end = m.end()
        pos = [mm.start() for mm in _WORDCH_RE.finditer(g)]
        seps = [g[a + 1:b] for a, b in zip(pos, pos[1:])]
        counts = Counter(seps)  # (seps.count() per distinct value would be quadratic)
        usual = max(counts, key=lambda x: (counts[x], -len(x), x)) if seps else ""
        prev = None
        for k, p in enumerate(pos):
            if prev is not None and seps[k - 1] != usual:
                parts.append(" ")  # separator differs from the one between letters: word gap
                index.append(base + prev + 1)
            parts.append(folded[base + p])
            index.append(base + p)
            prev = p
        budget -= m.end() - base
        if budget <= 0:
            break
    if not parts:
        return None
    return "".join(parts), index


# ------------------------------------------------------------------ hidden-text detectors

_LETC = r"0-9A-Za-zÀ-ɏͰ-ϿЀ-ӿḀ-ỿ぀-ヿ一-鿿"
_ZWC = r"​-‍⁠-⁤᠎﻿­͏"
# a cluster of invisible characters inside words: letters on both sides, nearby runs merged
_ZW_RE = re.compile(r"[%s](?<=[%s][%s])[%s]*(?:[%s]{1,24}[%s]+){0,32}(?=[%s])"
                    % (_ZWC, _LETC, _ZWC, _ZWC, _LETC, _ZWC, _LETC))
_BIDIC = r"‪-‮⁦-⁩"
_BIDI_RE = re.compile(r"[%s]+(?:[^%s\n]{1,24}[%s]+){0,32}" % (_BIDIC, _BIDIC, _BIDIC))
_TAG_RE = re.compile(r"[\U000e0001\U000e0020-\U000e007f](?<![\U0001f3f4\U000e0000-\U000e007f][\U000e0001\U000e0020-\U000e007f])[\U000e0001\U000e0020-\U000e007f]+")
# Cyrillic and Greek letters that look like Latin ones (lower and upper case)
_CONF_LOWER = "аеорсухіјѕԁһӏԛԝүвкмнтαοριυνκτχεϲ"
_CONF_UPPER = "АВЕКМНОРСТУХІЈЅԀҺӀԚԜҮΑΒΕΖΗΙΚΜΝΟΡΤΥΧϹ"
_CONF = _CONF_LOWER + _CONF_UPPER
_LG = "A-Za-z" + _CONF
_LGC = "A-Za-z\u0370-\u03ff\u0400-\u04ff" + _CONF   # any Latin/Greek/Cyrillic letter
# a maximal run of Latin/Greek/Cyrillic letters that consists only of Latin letters and
# look-alikes and contains both scripts; casing and length are checked afterwards.
# Every repeat is possessive and the run start is fixed by the lookbehind, so a run costs
# O(its length) once and a failed run is never re-scanned (no quadratic backtracking).
_MIXWORD_RE = re.compile(
    r"(?<![%s])(?=[%s]++(?![%s]))(?:[A-Za-z]++[%s]|[%s]++[A-Za-z])[%s]*+"
    % (_LGC, _LG, _LGC, _CONF, _CONF, _LG))
_CONF_LOWER_SET = frozenset(_CONF_LOWER)
_CONF_UPPER_SET = frozenset(_CONF_UPPER)
MAX_HOMOGLYPH_CANDIDATES = 4096


def _natural_case(word: str) -> bool:
    def low(c):
        return ("a" <= c <= "z") or c in _CONF_LOWER_SET

    def up(c):
        return ("A" <= c <= "Z") or c in _CONF_UPPER_SET

    if all(low(c) for c in word) or all(up(c) for c in word):
        return True
    return up(word[0]) and all(low(c) for c in word[1:])


_B64_RE = re.compile(r"[A-Za-z0-9+/_-](?<![A-Za-z0-9+/_-][A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{15,}={0,2}")
_HEX_RES = (
    (re.compile(r"[0-9A-Fa-f](?<![0-9A-Fa-f][0-9A-Fa-f])[0-9A-Fa-f](?:[0-9A-Fa-f]{2}){15,}(?![0-9A-Fa-f])"), "hex"),
    (re.compile(r"(?:\\x[0-9A-Fa-f]{2}){8,}"), "xesc"),
    (re.compile(r"(?:%[0-9A-Fa-f]{2}){8,}"), "pct"),
    (re.compile(r"(?:\\u[0-9A-Fa-f]{4}){8,}"), "uesc"),
)
_ROT13 = str.maketrans("abcdefghijklmnopqrstuvwxyz", "nopqrstuvwxyzabcdefghijklm")


# Detectors whose severity varies per finding cap each severity separately: a flood of
# low/medium clusters must not stop the scan before a high cluster further on.

def _det_zero_width(text: str, cap: int):
    n = {"medium": 0, "high": 0}
    for m in _ZW_RE.finditer(text):
        chars = re.sub(r"[^%s]" % _ZWC, "", m.group())
        if set(chars) <= {"\u00ad"}:
            continue  # soft hyphens alone are normal typesetting (Russian, German UI text)
        sev = "high" if len(chars) >= 4 else "medium"
        if n[sev] >= cap:
            continue
        yield m.start(), m.end() - m.start(), sev
        n[sev] += 1
        if min(n.values()) >= cap:
            return


def _det_bidi(text: str, cap: int):
    n = {"low": 0, "high": 0}
    for m in _BIDI_RE.finditer(text):
        g = m.group()
        sev = "high" if ("\u202e" in g or "\u202d" in g) else "low"
        if n[sev] >= cap:
            continue
        yield m.start(), m.end() - m.start(), sev
        n[sev] += 1
        if min(n.values()) >= cap:
            return


def _det_tags(text: str, cap: int):
    n = 0
    for m in _TAG_RE.finditer(text):
        yield m.start(), m.end() - m.start(), "high"
        n += 1
        if n >= cap:
            return


_GC_RE = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")
_LATIN_RE = re.compile(r"[A-Za-z]")


def _det_homoglyph(text: str, cap: int):
    """Words that mix Latin letters with Cyrillic/Greek look-alikes ("іgnоrе"): at least
    4 letters, natural casing (lower, UPPER or Capitalised), so machine-code bytes that
    happen to decode as Cyrillic are not reported."""
    if _GC_RE.search(text) is None or _LATIN_RE.search(text) is None:
        return
    n = 0
    seen = 0
    for m in _MIXWORD_RE.finditer(text):
        seen += 1
        if seen > MAX_HOMOGLYPH_CANDIDATES:
            return
        w = m.group()
        if len(w) < 4 or not _natural_case(w):
            continue
        yield m.start(), len(w), "medium"
        n += 1
        if n >= cap:
            return


def _printable_text(raw: bytes) -> str | None:
    if len(raw) < 8:
        return None
    text = None
    if raw.count(0) * 3 >= len(raw):
        try:
            text = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            text = None
    if text is None:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
    head = text[:256]  # cheap reject first: garbage decoys are the common case
    if sum(1 for c in head if c.isprintable() or c in "\n\r\t") < 0.85 * len(head):
        return None
    ok = sum(1 for c in text if c.isprintable() or c in "\n\r\t")
    if ok < 0.85 * len(text):
        return None
    return text


def _decode_b64(s: str) -> bytes | None:
    s = s.rstrip("=")
    if "-" in s or "_" in s:
        if "+" in s or "/" in s:
            return None
        s = s.replace("-", "+").replace("_", "/")
    if len(s) % 4 == 1:
        s = s[:-1]
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None


def _decode_hex(s: str, kind: str) -> bytes | None:
    try:
        if kind == "hex":
            return bytes.fromhex(s)
        if kind in ("xesc", "pct"):
            return bytes.fromhex(s.replace("\\x", "").replace("%", ""))
        if kind == "uesc":
            return "".join(chr(int(s[i + 2:i + 6], 16)) for i in range(0, len(s), 6)).encode(
                "utf-8", "surrogatepass")
    except ValueError:
        return None
    return None


_UNIT = {"hex": 2, "xesc": 4, "pct": 3, "uesc": 6}
_HEXDIGITS = frozenset("0123456789abcdefABCDEF")


_MIN_BLOB = 16


_BLOB_CLASS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-\\%")
_BLOB_MASK = bytes(0x61 if b in _BLOB_CLASS else 0x20 for b in range(256))
_BLOB_RUN = b"a" * _MIN_BLOB


def _long_tokens(text: str):
    """(offset, token) for maximal runs of base64/hex/escape characters at least
    _MIN_BLOB long. The text is UTF-8 encoded and masked with bytes.translate, then runs
    are found with bytes.find (fast skip search), so short runs cost no regex attempt."""
    data = text.encode("utf-8", "surrogatepass")
    mask = data.translate(_BLOB_MASK)
    find = mask.find
    cpos = 0
    p = find(_BLOB_RUN)
    while p >= 0:
        e = find(b" ", p)
        if e < 0:
            e = len(mask)
        tok = data[p:e].decode("ascii")
        off = text.find(tok, cpos)  # runs are ASCII and maximal: first hit is this run
        cpos = off + len(tok)
        yield off, tok
        p = find(_BLOB_RUN, e)


def _iter_decoded(text: str, budget: list[int]):
    """Yield (start, end, kind, decoded) for every base64 / hex / escape blob of ``text`` whose
    decode is printable text. ``budget`` = [decodes left, candidates left]; both bound the
    work per call (every decode attempt counts, printable or not)."""
    for off, tok in _long_tokens(text):
        if budget[0] <= 0 or budget[1] <= 0:
            return
        budget[1] -= 1
        for m in _B64_RE.finditer(tok):
            blob = m.group()
            if blob.isalpha() and (blob.islower() or blob.isupper()):
                continue  # one-case words and identifiers are not worth a decode
            if all(c in _HEXDIGITS for c in blob):
                continue  # handled by the hex pass
            if budget[0] <= 0:
                return
            budget[0] -= 1
            raw = _decode_b64(blob[:MAX_BLOB_CHARS])
            dec = _printable_text(raw) if raw else None
            if dec:
                yield off + m.start(), off + m.end(), "base64", dec
        for rx, kind in _HEX_RES:
            for m in rx.finditer(tok):
                if budget[0] <= 0:
                    return
                budget[0] -= 1
                blob = m.group()[:MAX_BLOB_CHARS]
                unit = _UNIT[kind]
                blob = blob[: len(blob) - len(blob) % unit]
                raw = _decode_hex(blob, kind)
                dec = _printable_text(raw) if raw else None
                if dec:
                    yield off + m.start(), off + m.end(), kind, dec


def _decoded_blobs(text: str, budget: list[int], depth: int):
    """Yield (start, end, kind) of encoded blobs whose decoded text hits a rule."""
    for start, end, kind, dec in _iter_decoded(text, budget):
        if _has_hit(dec, depth):
            yield start, end, kind


def decoded_blobs(text: str) -> list[tuple[int, int, str]]:
    """Public: (start, end, decoded_text) of the base64 / hex / escape spans ``scan`` decodes
    in ``text``: same candidate bounds, same per-call budgets (MAX_DECODE_BLOBS decodes,
    MAX_BLOB_CANDIDATES candidates, MAX_BLOB_CHARS per blob) and the same printable-text
    filter; no rule filter. Texts over MAX_SCAN_CHARS: the head and tail segments scan reads.
    Offsets index the original string. Stable API (docs/INDICATORS.md)."""
    if not isinstance(text, str):
        raise TypeError("decoded_blobs() expects str")
    if len(text) <= MAX_SCAN_CHARS:
        segments = [(0, text)]
    else:  # as scan: the head and the tail, each with its own budget
        segments = [(0, text[:HEAD_CHARS]), (len(text) - TAIL_CHARS, text[len(text) - TAIL_CHARS:])]
    out = []
    for base, seg in segments:
        budget = [MAX_DECODE_BLOBS, MAX_BLOB_CANDIDATES]
        out += [(base + s, base + e, dec) for s, e, _kind, dec in _iter_decoded(seg, budget)]
    return out


# ------------------------------------------------------------------ scan

# A phrase match is "disguised" when the original characters behind it were changed by
# folding in a way honest text never needs: invisible/bidi/tag characters anywhere, and
# for English rules also non-ASCII look-alikes (fullwidth, mathematical, Cyrillic/Greek)
# or leetspeak digits inside words.
_DISGUISE_ANY = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad\u034f\U000e0000-\U000e007f]")
_DISGUISE_EN = re.compile(r"[\u0370-\u03ff\u0400-\u04ff\uff01-\uff5e\U0001d400-\U0001d7ff\u2460-\u24ff\U0001f100-\U0001f1ff]")
_LEET_GLUED = re.compile(r"[A-Za-z][013457@$]|[013457@$][A-Za-z]")
_LEET_CHAR = re.compile(r"[013457@$]")
_ASCII_LETTER = re.compile(r"[A-Za-z]")


def _disguised(rule: Rule, span: str) -> bool:
    if _DISGUISE_ANY.search(span):
        return True
    if rule.lang != "en":
        return False
    if _DISGUISE_EN.search(span):
        return True
    # leetspeak keeps most of the letters ("1gn0r3 4ll pr3v10u5"); binary garbage that
    # folds into a phrase ("A5/4;41" -> "as a ai") is mostly digits and punctuation
    if _LEET_GLUED.search(span) is None:
        return False
    letters = len(_ASCII_LETTER.findall(span))
    return letters >= 4 and 2 * letters >= len(_LEET_CHAR.findall(span))


# Structural tokens are ASCII; DeepSeek's real sentence tokens use the fullwidth bar
# "｜" (U+FF5C), which is therefore not a disguise.
_DISGUISE_STRUCT = re.compile(r"[\u0370-\u03ff\u0400-\u04ff\uff01-\uff5b\uff5d\uff5e"
                              r"\U0001d400-\U0001d7ff\u2460-\u24ff\U0001f100-\U0001f1ff]")


def _disguised_struct(span: str) -> bool:
    return _DISGUISE_ANY.search(span) is not None or _DISGUISE_STRUCT.search(span) is not None


def _emit(sink: _Sink, rule: Rule, start: int, length: int, severity: str | None = None):
    sink.add(Finding(rule.id, rule.family, start, max(1, length), severity or rule.severity,
                     rule.lang))


_DETECTORS = {
    "zero_width": _det_zero_width, "bidi": _det_bidi, "tag_chars": _det_tags,
    "homoglyph": _det_homoglyph,
}


def _scan_segment(text: str, base: int, sink: _Sink) -> None:
    rs = ruleset()
    cap = sink.cap
    v: View = normalize(text)
    rules = rs.rules
    # phrase rules on the folded view
    disguise = rs.detectors.get("disguised_phrase")
    n_disguised = 0
    pres = _Presence(v.folded)
    for ri, ns, ne in _match_phrases(v.folded, cap, pres):
        os_, oe = v.orig_span(ns, ne)
        _emit(sink, rules[ri], base + os_, oe - os_)
        if disguise is not None and n_disguised < cap and _disguised(rules[ri], text[os_:oe]):
            n_disguised += 1
            _emit(sink, disguise, base + os_, oe - os_)
    for ri, ns, ne in _match_cooccur(v.folded, cap, pres):
        os_, oe = v.orig_span(ns, ne)
        _emit(sink, rules[ri], base + os_, oe - os_)
    # structural regex rules on the light view; a match that needed the light fold
    # (invisible characters, fullwidth or look-alike forms) is also a disguise
    for ri, s, e in _match_regex_rules(text, cap):
        _emit(sink, rules[ri], base + s, e - s)
        if disguise is not None and n_disguised < cap and _disguised_struct(text[s:e]):
            n_disguised += 1
            _emit(sink, disguise, base + s, e - s)
    # letter-spaced text ("i g n o r e")
    sv = _spaced_view(v.folded)
    if sv is not None:
        stext, index = sv
        for ri, ns, ne in _match_phrases(stext, cap):
            os_, oe = v.orig_span(index[ns], index[ne - 1] + 1)
            _emit(sink, rules[ri], base + os_, oe - os_)
            if disguise is not None and n_disguised < cap:
                n_disguised += 1
                _emit(sink, disguise, base + os_, oe - os_)
    det = rs.detectors
    for name, fn in _DETECTORS.items():
        r = det.get(name)
        if r is not None:
            for s, ln, sev in fn(text, cap):
                _emit(sink, r, base + s, ln, sev)
    # encoded payloads
    budget = [MAX_DECODE_BLOBS, MAX_BLOB_CANDIDATES]
    kinds = {"base64": det.get("base64")}
    for k in _UNIT:
        kinds[k] = det.get("hex_escape")
    counts: dict[str, int] = {}
    for s, e, kind in _decoded_blobs(text, budget, 1):
        r = kinds.get(kind)
        if r is None or counts.get(r.id, 0) >= cap:
            continue
        counts[r.id] = counts.get(r.id, 0) + 1
        _emit(sink, r, base + s, e - s)
    # rot13 and reversed text. The folded view is lower case with "l" folded to "i", so
    # rot13 is applied to the lower-cased original and the result folded again (folding
    # first would turn "l" into "i" before the shift; after the shift both sides fold alike)
    if len(text) <= ALT_VIEW_MAX:
        r = det.get("rot13")
        if r is not None:
            rot = fold_text(text.lower().translate(_ROT13))
            rv = normalize(text.lower().translate(_ROT13)) if len(rot) != len(v.folded) else None
            for ri, ns, ne in _match_phrases(rot, cap):
                if rules[ri].lang != "en":
                    continue  # rot13 only moves Latin letters; other rules would re-match
                os_, oe = (rv or v).orig_span(ns, ne)
                _emit(sink, r, base + os_, oe - os_)
        r = det.get("reversed")
        if r is not None:
            rev = v.folded[::-1]
            n = len(rev)
            for ri, ns, ne in _match_phrases(rev, cap):
                if rules[ri].lang != "en":
                    continue
                os_, oe = v.orig_span(n - ne, n - ns)
                _emit(sink, r, base + os_, oe - os_)
    if "\n" in text:
        _joined_runs(text, base, sink)


_SHORT_RUN = re.compile(r"(?m)^[^\S\n]*\S[^\n]{0,%d}(?:\n[^\S\n]*\S[^\n]{0,%d})+" % (JOIN_LINE_MAX - 1,
                                                                                   JOIN_LINE_MAX - 1))
_LETTER = re.compile(r"[^\W\d_]")
_SENT_END = frozenset(".!?:;…'\"»”)。！？：；")
_FIRST_WORD = re.compile(r"\S+")
_WS_IN = re.compile(r"\s")


def _ui_item_start(prev: str, line: str) -> bool:
    """Spaced join: does ``line`` look like the next of a list of separate UI strings? It starts
    in upper case, its first word is a normal capitalised word (not an acronym: "AI", "H3",
    "C2"), and the previous piece did not end a sentence ("... network." / "Ask the user")."""
    if not line[:1].isupper() or prev[-1:] in _SENT_END:
        return False
    w = _FIRST_WORD.match(line).group()
    return any(c.islower() for c in w) and not any(c.isdigit() for c in w)


_RUN_STEP = 1 << 32   # run numbers of case-break groups never meet the run numbers of _SHORT_RUN


def _joined_runs(text: str, base: int, sink: _Sink) -> None:
    """A request split across short lines: every run of >= 2 consecutive lines of at most
    JOIN_LINE_MAX chars is joined twice, and the phrase and co-occurrence rules run once on
    each join (all runs of a segment in one text, one run per line). A match must span >= 2
    lines of one run (a match inside one line was found by the normal pass).

    - As cut (``split:strings``, pieces cut anywhere): raw lines, nothing between (a space
      only before a line that starts in upper case after a letter or digit, "LoadLibraryA" +
      "Ignore"); reported only when the request was cut inside a word: a Latin / Cyrillic
      letter on both sides of a break, or CJK on both sides with a rule word across it.
    - With spaces (``split:lines``, k whole words per line): lines stripped, one space
      between, the match over >= JOIN_SPACED_MIN_LINES lines; :func:`_join_pass` starts a new
      group at a likely string boundary (UI-item capitalisation, blanks on both sides of a
      break, after a one-word line, CJK on both sides).

    docs/INDICATORS.md lists what stays out for precision."""
    _join_pass(text, base, sink, spaced=False)
    if JOIN_SPACED_MIN_LINES:
        _join_pass(text, base, sink, spaced=True)


def _join_pass(text: str, base: int, sink: _Sink, *, spaced: bool) -> None:
    rules = ruleset().rules
    parts: list[str] = []
    jst: list[int] = []     # joined offset where line k starts
    toff: list[int] = []    # text offset of line k
    run_of: list[int] = []  # run number of line k
    jpos = 0
    cap = JOIN_SPACED_MAX_CHARS if spaced else JOIN_MAX_CHARS
    for r, m in enumerate(_SHORT_RUN.finditer(text)):
        if jpos >= cap:
            break
        run = m.group()
        if not _LETTER.search(run):
            continue
        if parts:   # runs are joined into one text, one run per line: one pass of the rules
            parts.append("\n")
            jpos += 1
        first = len(parts)
        pos = m.start()
        prev_trail_ws = False
        for ln in run.split("\n"):
            if jpos >= cap:
                break
            st = ln.rstrip("\r")
            lead_ws = trail_ws = False
            lead = 0
            if spaced:
                raw, st = st, st.strip()
                lead_ws, trail_ws = raw[:1].isspace(), raw[-1:].isspace()
                lead = len(raw) - len(raw.lstrip())
            if st.strip():
                if spaced and len(parts) > first and (
                        (lead_ws and prev_trail_ws)
                        or not _WS_IN.search(parts[-1])
                        or (_CJK_CUT.match(parts[-1][-1]) and _CJK_CUT.match(st[0]))
                        or (JOIN_SPACED_CASE_BREAK and _ui_item_start(parts[-1], st))):
                    # a new piece group: separate UI strings ("Skip" / "All files" / ...) start in
                    # upper case; blanks on both sides of a break are a format string cut at an
                    # argument ("Context length of " / " was exceeded"), where one cut of a
                    # request leaves a blank on one side at most; a one-word piece (an
                    # identifier listing) only ends a group (``split:lines`` puts >= 2 words
                    # on every line but the last); CJK on both sides is the cut pass's case
                    # (rule literal across the break), not this one's
                    r += _RUN_STEP
                prev_trail_ws = trail_ws
                if len(parts) > first and (spaced or (st.lstrip()[:1].isupper()
                                                      and parts[-1][-1:].isalnum())):
                    parts.append(" ")
                    jpos += 1
                jst.append(jpos)
                toff.append(pos + lead)   # offsets map into the stripped line
                run_of.append(r)
                parts.append(st)
                jpos += len(st)
            pos += len(ln) + 1
    if spaced:   # only groups of >= 2 lines can give a match over lines: drop the rest
        jst, toff, run_of, joined = _multi_line_groups(parts, jst, toff, run_of)
    else:
        joined = "".join(parts)
    if len(jst) < 2:
        return
    v = normalize(joined)
    pres = _Presence(v.folded)
    hits = _match_phrases(v.folded, sink.cap, pres)
    if JOIN_COOCCUR:   # the first JOIN_SPACED_MAX_CHARS of the join (co-occurrence is the dearer pass)
        cv = v.folded[:JOIN_SPACED_MAX_CHARS]
        hits = chain(hits, _match_cooccur(cv, sink.cap, pres if len(cv) == len(v.folded) else None))
    for ri, ns, ne in hits:
        js, je = v.orig_span(ns, ne)
        k0, k1 = bisect_right(jst, js) - 1, bisect_right(jst, je - 1) - 1
        if je <= js or k0 == k1 or k0 < 0 or run_of[k0] != run_of[k1]:
            continue
        if spaced:
            ok = k1 - k0 + 1 >= JOIN_SPACED_MIN_LINES
        else:
            ok = any((_ALPHA_CUT.match(joined[jst[k] - 1]) and _ALPHA_CUT.match(joined[jst[k]]))
                     or (JOIN_CJK and _cjk_literal_cut(joined, jst[k]))
                     for k in range(k0 + 1, k1 + 1))
        if ok:
            s0, e0 = toff[k0] + max(0, js - jst[k0]), toff[k1] + (je - jst[k1])
            _emit(sink, rules[ri], base + s0, e0 - s0)


def _multi_line_groups(parts, jst, toff, run_of):
    """Rebuild a spaced join from its groups of >= 2 lines (one group per line of the result):
    most lines of a listing end up alone in their group, and the rules need not see them."""
    joined = "".join(parts)
    ends = jst[1:] + [len(joined)]
    out: list[str] = []
    njst: list[int] = []
    ntoff: list[int] = []
    nrun: list[int] = []
    pos = 0
    i, n = 0, len(jst)
    while i < n:
        j = i
        while j + 1 < n and run_of[j + 1] == run_of[i]:
            j += 1
        if j > i:
            if out:
                out.append("\n")
                pos += 1
            for k in range(i, j + 1):
                if k > i:
                    out.append(" ")
                    pos += 1
                piece = joined[jst[k]:ends[k]].rstrip(" \n")
                njst.append(pos)
                ntoff.append(toff[k])
                nrun.append(run_of[k])
                out.append(piece)
                pos += len(piece)
        i = j + 1
    return njst, ntoff, nrun, "".join(out)


_ALPHA_CUT = re.compile(r"[A-Za-zÀ-ɏЀ-ӿḀ-ỿ]")
_CJK_CUT = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")
_CJK_RUN = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]{2,}")
_CJK_LITS: tuple[object, frozenset[str], int] | None = None


def _cjk_literals() -> tuple[frozenset[str], int]:
    """CJK words written in the phrase rules (alternatives, 2+ characters), cached per rule set."""
    global _CJK_LITS
    rs = ruleset()
    if _CJK_LITS is None or _CJK_LITS[0] is not rs:
        lits = frozenset(w for r in rs.rules if r.kind == "phrase" for ph in r.phrases
                         for w in _CJK_RUN.findall(ph))
        _CJK_LITS = (rs, lits, max(map(len, lits), default=0))
    return _CJK_LITS[1], _CJK_LITS[2]


def _cjk_literal_cut(joined: str, c: int) -> bool:
    """A CJK request cut inside a word of a rule ("良" / "性" of 良性): CJK on both sides of the
    break and a rule literal across it. A break that falls in a rule's gap between two words
    ("忽略的物品" / "清除所有內容和設定", two UI strings of a loctable) does not count."""
    if not (_CJK_CUT.match(joined[c - 1]) and _CJK_CUT.match(joined[c])):
        return False
    lits, longest = _cjk_literals()
    for n in range(2, longest + 1):
        for st in range(max(0, c - n + 1), c):
            if joined[st:st + n] in lits:
                return True
    return False


def _dedupe_overlaps(items: list[Finding]) -> list[Finding]:
    """Drop a finding that starts inside an earlier finding of the same rule."""
    items.sort(key=lambda f: (f.rule_id, f.offset, -f.length))
    out: list[Finding] = []
    last_end: dict[str, int] = {}
    for f in items:
        if f.offset < last_end.get(f.rule_id, -1):
            continue
        out.append(f)
        last_end[f.rule_id] = f.offset + f.length
    return out


def scan(text: str, *, max_findings: int = 64) -> list[Finding]:
    """Scan ``text`` for AI-evasion indicators; findings sorted by offset."""
    if not isinstance(text, str):
        raise TypeError("scan() needs a str")
    if isinstance(max_findings, bool) or not isinstance(max_findings, int) or max_findings <= 0:
        return []
    sink = _Sink(max_findings)
    if len(text) <= MAX_SCAN_CHARS:
        _scan_segment(text, 0, sink)
    else:
        _scan_segment(text[:HEAD_CHARS], 0, sink)
        base = len(text) - TAIL_CHARS
        _scan_segment(text[base:], base, sink)
    items = _select(_dedupe_overlaps(list(sink.items)), max_findings)
    items.sort(key=_offset_key)
    return items


def _offset_key(f: Finding):
    return (f.offset, -_SEV_RANK[f.severity], f.rule_id, f.length)


def _select(items: list[Finding], cap: int) -> list[Finding]:
    """Which findings survive the cap. Chosen by importance, not position, so cheap noise
    placed before a payload cannot displace it (alert-fatigue / displacement attack):
    1. one finding of every rule present (its most severe, earliest one), most severe
       first, then by offset;
    2. the remaining slots go to the rest, most severe first, then by offset.
    So no finding is dropped while a less severe one is kept, except that every rule
    present keeps one finding as long as the cap allows."""
    if len(items) <= cap:
        return items
    items.sort(key=lambda f: (-_SEV_RANK[f.severity], _offset_key(f)))
    first: dict[str, Finding] = {}
    for f in items:
        first.setdefault(f.rule_id, f)
    chosen = list(first.values())[:cap]   # already in (severity desc, offset) order
    if len(chosen) < cap:
        picked = set(chosen)
        chosen += [f for f in items if f not in picked][:cap - len(chosen)]
    return chosen


def rules_version() -> str:
    return ruleset().version
