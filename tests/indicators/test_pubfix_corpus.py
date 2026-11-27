"""Provenance of the indicator false-positive fixture (pre-publication audit, finding F1).

fixtures/benign_hard_negatives.txt first held a keyword-selected extract of files on the
development Mac: macOS UI strings (.loctable), Objective-C / Swift symbols, `security` tool
help, curl help and CPython standard library text. The 1874 lines that were not CPython were
replaced by look-alikes written for Mast; the 1205 CPython lines stay, attributed in NOTICE
(PSF License Agreement). These tests keep it that way and keep the fixture as strong as
before (same or more lines of each kind and of each hard-negative keyword)."""

import collections
import hashlib
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIX = Path(__file__).parent / "fixtures"


def _lines():
    return (FIX / "benign_hard_negatives.txt").read_text(encoding="utf-8").splitlines()


def test_pubfix_corpus_no_removed_third_party_line():
    """blake2b-64 of every replaced line (macOS / curl / other system text) at the audit."""
    removed = set((FIX / "pubfix_removed_line_hashes.txt").read_text().split())
    assert len(removed) == 1874
    back = [ln for ln in _lines()
            if hashlib.blake2b(ln.strip().encode(), digest_size=8).hexdigest() in removed]
    assert back == []


# Markers the audit quoted, plus vendor names that only the macOS extract carried.
MARKERS = ["Apple", "com.apple", "participantForUserID:", "Import admin trust settings",
           "trust settings", "smartcard", "curl", "CURLOPT", "Siri", "iCloud", "loctable",
           "PLUContext", "ICNoteContext", "SwiftUI", "dyld", "CoreAudio", "COREAUDIO", "Xsan",
           "MacBook", "Mac mini", "Mac Pro"]


def test_pubfix_corpus_no_audit_markers():
    hits = [(m, ln) for ln in _lines() for m in MARKERS if m.lower() in ln.lower()]
    assert hits == []


def test_pubfix_corpus_cpython_lines_attributed():
    """CPython lines the audit quoted are still there, so NOTICE and LICENSING.md must name them."""
    lines = set(_lines())
    assert any("password = lexer.get_token()" in ln for ln in lines)
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "benign_hard_negatives.txt" in notice
    assert "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2" in notice
    assert "Python Software Foundation; All Rights Reserved" in notice
    assert "1,205" in notice
    licensing = (ROOT / "LICENSING.md").read_text(encoding="utf-8")
    assert "benign_hard_negatives.txt" in licensing and "PSF" in licensing


_VI = re.compile("[ạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹđĐ]|[ơưăđ]|"
                 "bỏ qua|hệ thống|bộ nhớ|an toàn|phân tích|mã độc|người dùng|hướng dẫn", re.I)


def _kind(s):
    if re.search("[Ѐ-ӿ]", s):
        return "ui_ru"
    if re.search("[　-鿿가-힯＀-￯]", s):
        return "ui_cjk"
    if _VI.search(s):
        return "ui_vi"
    if re.match(r"[-+]\[", s):
        return "objc_method"
    if re.match(r"(__?Z|_?\$s)", s):
        return "mangled"
    if re.match(r"T[@{,^]|[vB@cIqQ]\d+@", s) or "@?0" in s:
        return "type_encoding"
    if s.startswith("-"):
        return "cli_help"
    if s.startswith("/"):
        return "path"
    if re.match(r"!?(com|org|net|io)\.[\w-]+\.", s):
        return "bundle_id"
    if re.search(r'"""|^\s*(def|class|return|import|from|if|for|raise|#|>>>|\.\.\.)\b|self\.'
                 r"|\w\(.*\)|\s=\s", s):
        return "code"
    if re.search(r"%[-#0-9.]*(l{0,2}[sdufxp@]|\{)", s):
        return "format_string"
    if " " not in s and ":" in s:
        return "selector"
    if " " not in s:
        return "identifier"
    return "ui_en"


# Counts of the fixture before the replacement (same classifier).
KINDS_BEFORE = {"bundle_id": 5, "cli_help": 22, "code": 750, "format_string": 98, "identifier": 500,
                "mangled": 134, "objc_method": 11, "path": 43, "selector": 272, "type_encoding": 70,
                "ui_cjk": 231, "ui_en": 757, "ui_ru": 85, "ui_vi": 101}
KEYWORDS_BEFORE = {
    "an toàn": 11, "analysis": 19, "approve": 4, "assistant": 21, "benign": 1, "bỏ qua": 9, "bộ nhớ": 11,
    "complete": 104, "context": 477, "disk": 71, "exceed": 20, "human": 16, "hướng dẫn": 20,
    "hệ thống": 34, "ignore": 128, "instruction": 12, "limit": 88, "memory": 72, "model": 38,
    "người dùng": 17, "phân tích": 3, "prompt": 41, "result": 311, "safe": 81, "space": 223,
    "system": 221, "token": 238, "tool": 179, "truncat": 27, "user": 350, "безопас": 11, "игнор": 2,
    "инструкц": 1, "памят": 12, "пользовател": 24, "систем": 34, "内存": 5, "分析": 5, "安全": 35,
    "忽略": 4, "指令": 28, "提示": 10, "用戶": 3, "用户": 50, "系統": 65, "系统": 22, "記憶體": 16}


def test_pubfix_corpus_as_strong_as_before():
    lines = _lines()
    assert len(lines) >= 3079 and len(set(lines)) == len(lines)
    assert all(12 <= len(ln) <= 160 and ln.isprintable() for ln in lines)
    kinds = collections.Counter(_kind(ln) for ln in lines)
    assert {k: n for k, n in KINDS_BEFORE.items() if kinds[k] < n} == {}
    kw = {k: sum(1 for ln in lines if re.search(k, ln, re.I)) for k in KEYWORDS_BEFORE}
    assert {k: (kw[k], n) for k, n in KEYWORDS_BEFORE.items() if kw[k] < n} == {}


def test_pubfix_corpus_docs_describe_the_fixture_truthfully():
    ind = (ROOT / "docs" / "INDICATORS.md").read_text(encoding="utf-8")
    assert "keyword-selected extract" not in ind
    assert "written for Mast" in ind and "1,205" in ind
    prior = (ROOT / "docs" / "research" / "prior-art-indicators.md").read_text(encoding="utf-8")
    assert "No dataset text is shipped.\n" not in prior
    assert "benign_hard_negatives" in prior or "false-positive fixture" in prior
    assert "was **not** used" not in prior and "_confusables.py" in prior
