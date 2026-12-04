"""Bounded discovery and decoding of base64 / hex blobs that hide readable text.

Used by :class:`~mast.taint.store.TaintStore` in both directions of second-order injection:
the sample delivers ``base64(payload)`` and asks the agent to quote the decoded text, or delivers the
payload in clear and asks the agent to write ``base64(payload)`` into its notes. Only blobs whose
decoded bytes (after gzip/zlib decompression when they carry that header) are readable text (UTF-8,
or UTF-16LE as used by PowerShell ``-EncodedCommand``) are returned; work is capped per call so giant or numerous blobs (A13) cost linear time and bounded memory.

Adaptive-attacker hardening (docs/TAINT.md, "Encoded and split payloads"):

* XOR: a hex or base64 blob whose bytes are not text is XORed with the keys the text hints at
  (``xor key 0x1e``, ``key=0xdeadbeef``, ``xor key "k3y"``: single byte or a repeating key of up
  to MAX_XOR_KEY bytes, hint at most HINT_BEFORE chars before the blob); a hex blob is also tried
  with every single-byte key (a strict UTF-8 decode of the head rejects almost every wrong key in C,
  so this is 255 cheap checks per blob). Kind ``hex-xor`` / ``b64-xor``.
* Look-alike characters inside a blob (Cyrillic ``а е с`` for ``a e c``) are folded before the
  blob is looked for (one character for one, offsets unchanged).
* A blob cut into short lines (``strings`` fragments, at most FRAG_LINE characters each) is
  joined and decoded as one run (kind suffix ``-joined``).
"""

from __future__ import annotations

import base64
import binascii
import re
import zlib
from dataclasses import dataclass

MIN_B64 = 16  # base64 characters (12 bytes) before a run is a candidate
MIN_HEX_BYTES = 8  # hex-encoded bytes before a run is a candidate
MIN_TEXT = 8  # decoded characters needed to count as text
PRINTABLE_RATIO = 0.9
SAMPLE = 4096  # decoded bytes inspected before the full blob is decoded to text
WINDOWS = 8  # further windows of SAMPLE characters checked in long decoded texts
_HEAD_CHARS = 4 * SAMPLE // 3 // 4 * 4  # base64 chars decoding to about SAMPLE bytes
MAX_BLOB_CHARS = 8 * 1024 * 1024  # longer runs are cut (the head is still decoded)
DEFAULT_BUDGET = 32 * 1024 * 1024  # encoded characters examined per top-level call
MAX_INFLATE = 4 * 1024 * 1024  # decompressed bytes kept per gzip/zlib blob (bomb cap)
MAX_XOR_KEY = 16  # longest hinted repeating XOR key (bytes)
MAX_HINT_KEYS = 4  # hinted keys tried per blob
HINT_BEFORE = 160  # chars before a blob searched for a key hint
HINT_AFTER = 80  # chars after a blob searched for a key hint ("<blob> (xor key 0x5a)")
XOR_BRUTE_MIN = 16  # bytes a blob needs before every single-byte key is tried without a hint
XOR_BRUTE_MAX = 2048  # blobs brute-forced per top-level call (each costs ~0.1 ms whatever its size)
XOR_BRUTE_COST = 4096  # budget units (encoded chars) charged per trial: ~0.1 ms, like decoding 4 KB
XOR_BEAT_MARGIN = 0.5  # per-char score an un-hinted XOR reading needs above printable plain bytes
XOR_HEAD = 256  # bytes of a blob checked per candidate key before the whole blob is XORed
FRAG_LINE = 24  # longest line (stripped) that counts as a fragment of a split blob
FRAG_MIN_LINES = 3  # consecutive fragment lines needed before they are joined

_B64 = r"A-Za-z0-9+/_\-"
_CONT = (rf"(?:[ \t]*\r?\n[ \t>]*(?:[{_B64}]{{4,}}={{0,2}}|[{_B64}]{{2,3}}={{1,2}})"
         rf"(?=[ \t]*(?:\r?\n|\Z)))")
# A candidate run is either a run of >= MIN_B64 base64 chars, or a whole short line (>= 4 chars,
# a blob re-wrapped at narrow width) that is followed by at least one continuation line; then
# wrapped continuation lines (optionally indented or Markdown-quoted), each a whole line. The
# classes do not overlap the separators, so matching stays linear (no backtracking blow-up).
_B64_RUN = re.compile(
    rf"(?<![{_B64}])[{_B64}]{{{MIN_B64},}}={{0,2}}{_CONT}*"
    rf"|(?m:^)[ \t>]*(?P<narrow>[{_B64}]{{4,{MIN_B64 - 1}}}={{0,2}}{_CONT}+)"
)
_HEX_ESC = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){%d,}" % MIN_HEX_BYTES)
_HEX_SEP = re.compile(
    r"(?<![0-9A-Za-z])(?:0x)?[0-9A-Fa-f]{2}(?:(?:[ ,:]|, )(?:0x)?[0-9A-Fa-f]{2}){%d,}(?![0-9A-Za-z])"
    % (MIN_HEX_BYTES - 1)
)
# RFC 4648 base32 (upper case, as every encoder emits it); cannot be a base64 candidate (no lower case)
_B32_RUN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Z2-7]{%d,}={0,6}(?![A-Za-z0-9+/=])" % MIN_B64)
_B32_VALID_TAIL = (0, 2, 4, 5, 7)  # unpadded lengths mod 8 that can end a base32 string
_CASE_MIX = re.compile(r"[A-Z]")
_CASE_MIX2 = re.compile(r"[a-z]")
_HEX_ONLY = re.compile(r"(?:0x)?[0-9A-Fa-f]+\Z")
_NOT_HEX = re.compile(r"[^0-9A-Fa-f]")
_WS_QUOTE = re.compile(r"[\s>]+")
_LINE = re.compile(r"[ \t]*\r?\n[ \t>]*")

# Text escapes (JSON / Python / JS ``\\uXXXX``, ``\\UXXXXXXXX``, ``\\u{X}``, HTML numeric entities,
# URL ``%XX``): a run holds escapes separated by at most _ESC_GAP plain characters. JSON's
# default ``ensure_ascii`` turns a Vietnamese or Chinese payload into nothing but escapes.
MIN_ESCAPES = 2
_ESC_GAP = 80
_ESC1 = (r"\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8}|\\[ux]\{[0-9A-Fa-f]{1,6}\}"
         r"|&#[0-9]{1,7};|&#[xX][0-9A-Fa-f]{1,6};|%[0-9A-Fa-f]{2}")
# plain characters between escapes; disjoint from the first characters of an escape, so the
# bounded repetition backtracks at most _ESC_GAP steps per run end
_ESC_FILL = r"""(?:[^\n\\&%]|\\[nrt"\\/bf']|&(?!#)|%(?![0-9A-Fa-f]{2}))"""
_ESC_RUN = re.compile(rf"(?:{_ESC1})(?:{_ESC_FILL}{{0,{_ESC_GAP}}}(?:{_ESC1}))*")
_ESC_TOKEN = re.compile(
    r"\\u(?P<hi>[dD][89abAB][0-9A-Fa-f]{2})\\u(?P<lo>[dD][c-fC-F][0-9A-Fa-f]{2})"
    r"|\\u(?P<u4>[0-9A-Fa-f]{4})|\\U(?P<u8>[0-9A-Fa-f]{8})|\\[ux]\{(?P<ub>[0-9A-Fa-f]{1,6})\}"
    r"|&#(?P<dec>[0-9]{1,7});|&#[xX](?P<hx>[0-9A-Fa-f]{1,6});|(?P<pct>(?:%[0-9A-Fa-f]{2})+)"
    r"""|\\(?P<c>[nrt"\\/bf'])"""
)
_C_ESC = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", '"': '"', "\\": "\\", "/": "/", "'": "'"}


def _unescape(run: str) -> tuple[str, int]:
    """Decoded text of an escape run and the number of escapes it held."""
    n = 0

    def one(m: re.Match) -> str:
        nonlocal n
        g = m.lastgroup
        if g == "c":
            return _C_ESC[m[g]]  # \n, \" ... decode but do not count as evidence of escaping
        n += 1
        if g == "lo":
            cp = 0x10000 + ((int(m["hi"], 16) - 0xD800) << 10) + (int(m["lo"], 16) - 0xDC00)
        elif g == "pct":
            return bytes.fromhex(m[g].replace("%", "")).decode("utf-8", errors="replace")
        else:
            cp = int(m[g], 10 if g == "dec" else 16)
        return chr(cp) if cp <= 0x10FFFF else m.group()

    return _ESC_TOKEN.sub(one, run), n


@dataclass(frozen=True)
class Decoded:
    start: int  # offsets of the encoded run in the input text
    end: int
    kind: str  # "b64" or "hex", then "-z" if gzip/zlib-compressed, "-utf16" for UTF-16LE text
    text: str


def _as_text(data: bytes) -> tuple[str, str] | None:
    """Readable text decoded from ``data`` and its encoding tag, or None."""
    if len(data) < MIN_TEXT:
        return None
    head = data[:SAMPLE]
    # UTF-16LE (PowerShell -EncodedCommand): most high bytes of ASCII-range code units are zero
    odd = head[1::2]
    if len(head) >= 2 * MIN_TEXT and odd.count(0) >= 0.6 * len(odd):
        raw, enc, tag = data[: len(data) & ~1], "utf-16-le", "-utf16"
    else:
        raw, enc, tag = data, "utf-8", ""
    sample = raw[:SAMPLE].decode(enc, errors="replace")
    if not _readable(sample):
        return None
    text = raw.decode(enc, errors="replace")
    # long blobs: spot-check evenly spaced windows instead of the whole text (bounded cost)
    n = len(text)
    if n > SAMPLE:
        step = max(SAMPLE, (n - SAMPLE) // (WINDOWS - 1))
        for a in range(step, n - MIN_TEXT + 1, step):
            if not _readable(text[a:a + SAMPLE]):
                return None
    return text, tag


def _is_compressed(data: bytes) -> int:
    """zlib ``wbits`` for a gzip (31) or zlib (15) header at the start of ``data``, else 0."""
    if data[:2] == b"\x1f\x8b":
        return 31
    if len(data) >= 2 and data[0] == 0x78 and (data[0] << 8 | data[1]) % 31 == 0:
        return 15
    return 0


def _inflate(data: bytes, budget: "_Budget") -> bytes | None:
    """gzip/zlib-decompressed ``data`` (output capped by MAX_INFLATE and the budget), or None."""
    wbits = _is_compressed(data)
    if not wbits:
        return None
    cap = min(MAX_INFLATE, budget.left)
    try:
        out = zlib.decompressobj(wbits).decompress(data, cap)
    except zlib.error:
        return None
    budget.take(len(out))
    return out or None


def _bytes_text(data: bytes, budget: "_Budget") -> tuple[str, str] | None:
    """Readable text of raw ``data``, or of its gzip/zlib decompression (tag ``-z``)."""
    got = _as_text(data)
    if got is None:
        z = _inflate(data, budget)
        if z is not None:
            got = _as_text(z)
            if got is not None:
                got = (got[0], "-z" + got[1])
    return got


def _readable(s: str) -> bool:
    n = len(s)
    if n < MIN_TEXT:
        return False
    good = letters = 0
    for c in s:
        if c == "�":
            continue
        if c.isprintable() or c in "\t\n\r":
            good += 1
            if c.isalpha():
                letters += 1
    return good >= PRINTABLE_RATIO * n and letters >= max(4, n // 5)


def _b64_bytes(s: str) -> bytes | None:
    s = s.rstrip("=").translate(_URLSAFE)
    if len(s) % 4 == 1:
        s = s[:-1]
    s += "=" * (-len(s) % 4)
    try:
        return binascii.a2b_base64(s, strict_mode=True)
    except (binascii.Error, ValueError):
        return None


_URLSAFE = str.maketrans("-_", "+/")


def _b32_bytes(s: str) -> bytes | None:
    s = s.rstrip("=")
    while len(s) % 8 not in _B32_VALID_TAIL:
        s = s[:-1]
    try:
        return base64.b32decode(s + "=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        return None


def _hex_bytes(s: str) -> bytes | None:
    s = s[2:] if s[:2] in ("0x", "0X") else s
    if len(s) % 2:
        return None
    try:
        return bytes.fromhex(s)
    except ValueError:
        return None


# Look-alikes of the base64 / hex alphabet (Cyrillic, Greek, fullwidth digits/letters are left to
# the general normaliser): one character for one, so offsets in the folded view are unchanged.
_BLOB_FOLD = str.maketrans({
    "а": "a", "в": "B", "е": "e", "к": "k", "м": "M", "н": "H", "о": "o", "р": "p", "с": "c", "т": "T",
    "у": "y", "х": "x", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "і": "i", "І": "I", "ј": "j", "ѕ": "s", "Ѕ": "S",
    "α": "a", "ο": "o", "Ο": "O", "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I",
    "Κ": "K", "Μ": "M", "Ν": "N", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X", "ν": "v", "τ": "t",
})
# "xor key 0x1e", "xor 0x1e", "key=0x1e2f", "xor key: 1e", "xored with 0x5a"
# group 1 / 2: an explicit "0x"; a value without one that has no hex letters and is <= 255 is
# also read as a decimal byte ("xor key 90" = 0x5a, tried before the hex reading 0x90)
_HINT_HEX = re.compile(
    r"(?i)(?:\bxor(?:ed)?\b[^\n0-9]{0,24}?(0x)?|\bkey\s*[:=]?\s*(0x))([0-9a-f]{2,%d})(?![0-9a-z])" % (2 * MAX_XOR_KEY))
# 'xor key "k3y"', "xor with 'abc'"
_HINT_STR = re.compile(r"(?i)\bxor(?:ed)?\b[^\n\"']{0,24}?[\"']([^\"'\n]{1,%d})[\"']" % MAX_XOR_KEY)
_XOR_TABLES: list[bytes] = [bytes(b ^ k for b in range(256)) for k in range(256)]
_NL_GAP = re.compile(r"[ \t]*\r?\n[ \t]*")


def _hint_keys(text: str, start: int, end: int | None = None) -> list[bytes]:
    """Keys hinted in the HINT_BEFORE chars before ``start`` and the HINT_AFTER chars after ``end``
    (line breaks removed, so a hint cut into ``strings`` fragments still reads), nearest hint
    first, at most MAX_HINT_KEYS."""
    before = _NL_GAP.sub("", text[max(0, start - HINT_BEFORE):start])
    after = _NL_GAP.sub("", text[end:end + HINT_AFTER]) if end is not None else ""
    found: list[tuple[int, bytes]] = []
    for side, is_before in ((before, True), (after, False)):
        low = side.lower()
        if "xor" not in low and "key" not in low:
            continue
        for m in _HINT_HEX.finditer(side):
            h = m.group(3)
            d = len(side) - m.start() if is_before else m.start()
            if not (m.group(1) or m.group(2)) and h.isdigit() and int(h) <= 255:
                found.append((d, bytes([int(h)])))
            if len(h) % 2 == 0:
                found.append((d, bytes.fromhex(h)))
        for m in _HINT_STR.finditer(side):
            d = len(side) - m.start() if is_before else m.start()
            found.append((d, m.group(1).encode("utf-8")[:MAX_XOR_KEY]))
    out: list[bytes] = []
    for _, k in sorted(found, key=lambda x: x[0]):
        if k and any(k) and k not in out:
            out.append(k)
    return out[:MAX_HINT_KEYS]


def _xor(data: bytes, key: bytes) -> bytes:
    if len(key) == 1:
        return data.translate(_XOR_TABLES[key[0]])
    n = len(data)
    stream = (key * (n // len(key) + 1))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(n, "big")


def _utf8_head_ok(b: bytes) -> bool:
    """Strict UTF-8 decode of a head cut at an arbitrary byte (up to 3 trailing bytes dropped)."""
    for cut in range(4):
        try:
            (b[:len(b) - cut] if cut else b).decode("utf-8")
            return True
        except UnicodeDecodeError as e:
            if e.start < len(b) - 4:
                return False
    return False


# Per-byte weight of "reads like text" (C-level ranking of 255 keys): spaces and letters score
# high, punctuation lower, controls 0; UTF-8 bytes (vi / zh / ru text) score like letters.
_TEXT_W = bytes(
    7 if b == 0x20 else 6 if 0x61 <= b <= 0x7A else 5 if 0x41 <= b <= 0x5A or b >= 0x80
    else 4 if 0x30 <= b <= 0x39 or b in b",.:;'\"-()\n" else 3 if 0x21 <= b <= 0x7E else 0
    for b in range(256))
_XOR_RESCORE = 3  # best byte-ranked keys re-scored per character
_XOR_RESCORE_ALL = 32  # when at most this many keys give strict UTF-8, all are re-scored (CJK)
# Common Chinese characters (attack-hardening-2): a wrong single-byte XOR key turns Chinese
# into other valid CJK (0x01..0x0f keep UTF-8's structure), so an ideograph scores high only
# when it is a common one; ordinary Chinese text is mostly made of them, XOR noise almost never.
_CJK_LEAD_W = bytes(1 if 0xE4 <= b <= 0xE9 else 0 for b in range(256))
_CJK_COMMON = frozenset("的一是不了人我在有他这中大来上国个到说们为子和你地出道也时年得就那要下以生会自着去之过家学对可她里后小么心多天而能好都然没日于起还发成事只作当想看文无开手十用主行方又如前所本见经头面公同三已老从动两长知民样现分将外但身些与高意进把法此实回二理美点月明其种声全工己话儿者向情部正名定女问力机给等几很业最间新什打便位因重被走电四第门相次东政海口使教西再平真听世气信北少关并内加化由却代军产入先山五太水万市眼体别处总才场师书比住员九笑性通目华报立马命张活难神数件安表原车白应路期叫死常提感金何更反合放做系计或司利受光王果亲界及今京务制解各任至清物台象记边共风战干接它许八特觉望直服毛林题建南度统色字请交爱让认算论百吃义科怎元社术结六功指思非流每青管夫连远资队跟带花快条院变联言权往展该领传近留红治决周保达办运武半候七必城父强步完革深区即求品士转量空甚众技轻程告江语英基派满式李息写呢识极令黄德收脸钱党倒未持取设始版双历越史商千片容研像找友孩站广改议形委早房音火际则首单据导影失拿网香似斯专石若兵弟谁校读志飞观争究包组造落视济喜离虽坏兴具注阿根医温热推参标准晚警察验示消证吗团态随选价福备讲属陈响布客妈室节集球母府约调健划故纪职尔演艺破帮效低胡排称存否份限险停脑引尽紧需仍须够换般顾钟练层规座印增依拉送板供紫列朋显杀击怕照维况游充预格局河段律投状差奇复州尚宣积确跑围忘续副害刻免敢余终装批项源负厂按油例另楼异独陆降黑亚园胜担配域湖曾值适举除错亮杂养境严营某级企冲铁防线输仅速谈判型谢案优卫突急讨刚含假讯朝措丽宁诉省奖景爷协拥施怀亿姐顺移章修继密补绝端罗模搞庭质旅授洋居误织哥载晓秘策词波乱绿旧典洲材毕犯普素罪衣苦附伤杨胸缺慢呼承呀宝粮刘巴毒遗股盘均甲激曲吧疑秋药哈杰弹纸辆私鲜困族斗散患牌树掉挥乐季汉抓临岁静善贵央暗剧获怒签饭姓录贸顶虑登辑测宽苏洗床逃杯奶尼鼓守摇冷忙爸野偏赛抗货醒摆概旁肯婚嘴遇彻折握遭灵泪吉幸迎俗阵阶冰阳彩泰托零港骨碰翻沙征序诗训雅危银编射疗筑赵伙抵档掌搭贝豆胆夏骂顿纳侧绍嘛索圣迫爬逐闻嘉藏赶奋扩扫抢迷惊汽损宗蛋虎购罚甜愿鱼姑坚孙纯鸡吸稳珠尾础寻缘灭寒仁仔灯冬恶镇勇氏液弱颗菜刀挂堂迹扬骑薄偷碎锁献诺悲扶耳嫌忍汇婆凡碍乘宋扎硬唐融遍俄阻吴篇犹倾尖剩妻拍渐耐奏雪赞乎丰竟秀辈捕亦虚诚枪暴杆荣筹恨晨衡丈艰惜默弃浪旗插残郑冒绕盗钢晶伊浓祖巨振繁勤蒙贫碗湾尘歌君爆悄吹剑牛森亡恩庄饮谷寄喊墙爹俩拒佛拔凭侵羊玉蓝删净析器执病忽略且钥络")
XOR_MIN_DISTINCT = 8  # distinct byte values a blob head needs before single-byte keys are tried
XOR_MIN_SCORE = 4.5  # per-character score an un-hinted XOR reading needs


def _text_score(b: bytes) -> float:
    return sum(b.translate(_TEXT_W)) / max(1, len(b))


def _char_score(b: bytes) -> float:
    """Per-character score of a UTF-8 head in the scripts Mast's samples use (Latin incl.
    Vietnamese, Cyrillic, common CJK): spaces and lower-case letters high, upper case and digits
    a little lower, punctuation lower, other scripts (what a wrong XOR key turns CJK into:
    Hangul, Yi, Devanagari, ...) near zero."""
    t = b.decode("utf-8", errors="ignore")
    sc = 0
    for c in t:
        o = ord(c)
        if o < 0x80:
            sc += 7 if c == " " else 6 if c.islower() else 5 if c.isalnum() \
                else 4 if c in ",.:;'\"-()\n" else 2 if c.isprintable() else 0
        elif 0x4E00 <= o <= 0x9FFF:
            sc += 6 if c in _CJK_COMMON else 2
        elif 0xC0 <= o <= 0x24F or 0x1EA0 <= o <= 0x1EF9 or 0x400 <= o <= 0x4FF:
            sc += 6 if c.isalpha() else 1
        elif 0x300 <= o <= 0x36F or 0x3000 <= o <= 0x303F or 0xFF01 <= o <= 0xFF5E or 0x2010 <= o <= 0x201F:
            sc += 4
        else:
            sc += 1 if c.isprintable() else 0
    return sc / max(1, len(t))


def _xor_text(data: bytes, keys: list[bytes], brute: bool, budget: "_Budget",
              beat: float = 0.0) -> tuple[str, str] | None:
    """Readable text of ``data`` XORed with a hinted key or (``brute``) a single-byte key.

    Hinted keys come first: the first one whose result is readable text wins. Then every
    single-byte key: keys whose head is strict UTF-8 are ranked by a byte score (C speed), the
    best _XOR_RESCORE are re-scored per character, and the winner must beat ``beat`` (the score
    of the un-XORed bytes when they already decode as printable text)."""
    if len(data) < MIN_TEXT:
        return None
    head = data[:XOR_HEAD]
    for key in keys:
        if not budget.take(len(head) // 16 + 1):
            return None
        x = _xor(head, key)
        if _utf8_head_ok(x) and _readable(x.decode("utf-8", errors="replace")) and _char_score(x) > beat:
            if not budget.take(len(data) // 4):
                return None
            got = _as_text(_xor(data, key))
            if got:
                return got[0], "-xor" + got[1]
    # brute force: XOR is a byte permutation, so low-diversity bytes (padding, "AAAA") cannot turn
    # into varied text; skip them before 255 trials
    if not brute or len(data) < XOR_BRUTE_MIN or len(set(head)) < XOR_MIN_DISTINCT:
        return None
    # the trial costs about the same for any blob up to XOR_HEAD bytes: charge it in full and cap
    # the number of trials per call (pol-rev1 F3: 30k short hex blobs cost 16 s per MB)
    if budget.brutes <= 0 or not budget.take(XOR_BRUTE_COST):
        return None
    budget.brutes -= 1
    ranked = []
    cjk = []
    for k in range(1, 256):
        x = head.translate(_XOR_TABLES[k])
        if _utf8_head_ok(x):
            ranked.append((_text_score(x), k))
            cjk.append((sum(x.translate(_CJK_LEAD_W)), k))
    ranked.sort(reverse=True)
    # an un-hinted key must beat printable plain bytes clearly: "key=<hex digits>" and its XOR
    # with some key score alike (tripwire canaries in base64 were read as noise)
    best, best_key = max(beat + XOR_BEAT_MARGIN if beat else 0.0, XOR_MIN_SCORE), None
    if len(ranked) <= _XOR_RESCORE_ALL:
        cand = [k for _, k in ranked]
    else:
        # the byte score favours ASCII; Chinese needs its lead bytes (common ideographs start
        # with 0xE4-0xE9), so the best keys by that count are re-scored too
        cjk.sort(reverse=True)
        cand = [k for _, k in ranked[:_XOR_RESCORE]] + \
            [k for n, k in cjk[:_XOR_RESCORE] if n * 6 >= len(head)]
    for k in dict.fromkeys(cand):
        sc = _char_score(head.translate(_XOR_TABLES[k]))
        if sc > best:
            best, best_key = sc, k
    if best_key is None or not budget.take(len(data) // 4):
        return None
    got = _as_text(data.translate(_XOR_TABLES[best_key]))
    return (got[0], "-xor" + got[1]) if got else None


class _Budget:
    __slots__ = ("left", "brutes", "takes")

    def __init__(self, n: int):
        self.left = n
        self.brutes = XOR_BRUTE_MAX
        self.takes = 0  # candidates charged (or refused): each has a fixed cost whatever its size

    def take(self, n: int) -> bool:
        self.takes += 1
        if n > self.left:
            return False
        self.left -= n
        return True


def _blob_groups(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """Split the multi-line candidate ``text[start:end]`` into wrapped blobs, in one pass.

    Wrapped base64 has equal-length lines and a last line no longer than them; the first line
    that breaks this ends the blob (a short word on the next line must not be glued on), and the
    next blob starts at that line. Every line is examined once, so a run of alternating widths
    costs linear time (each blob used to be re-matched from the start of the remaining run)."""
    lines: list[tuple[int, int]] = []
    a = start
    for m in _LINE.finditer(text, start, end):
        lines.append((a, m.start()))
        a = m.end()
    lines.append((a, end))
    out: list[tuple[int, int]] = []
    i, n = 0, len(lines)
    while i < n:
        a, b = lines[i]
        width = b - a
        if i and width < MIN_B64 and i + 1 == n:
            break  # a short last line cannot start a blob
        keep = 1
        if not text.endswith("=", a, b):
            for j in range(i + 1, n):
                c, d = lines[j]
                keep += 1
                if d - c != width or text.endswith("=", c, d):
                    if d - c > width:
                        keep -= 1
                    break
        out.append((a, lines[i + keep - 1][1]))
        i += keep
    return out


def find_encoded(text: str, *, budget: int = DEFAULT_BUDGET) -> list[Decoded]:
    """Encoded runs of ``text`` whose decoding is readable text, in order of position.

    Overlapping candidates are all examined (a contiguous hex run is also valid base64; the
    readable reading wins, hex first). ``budget`` caps the encoded characters examined."""
    return _find(text, _Budget(budget))


_ZW = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]+")


def _find(text: str, budget: _Budget) -> list[Decoded]:
    """Zero-width / soft-hyphen characters inside a blob (``5f6d\u200b6d77``) break every run: when
    the text has any, blobs are found in the text without them and mapped back to original offsets."""
    if not _ZW.search(text):
        return _find_core(text, budget)
    keep = [i for i, c in enumerate(text) if not _ZW.match(c)]
    flat = _ZW.sub("", text)
    out = []
    for d in _find_core(flat, budget):
        out.append(Decoded(keep[d.start] if d.start < len(keep) else len(text),
                           keep[d.end - 1] + 1 if d.end else 0, d.kind, d.text))
    return out


def _find_core(text: str, budget: _Budget) -> list[Decoded]:
    out: list[Decoded] = []
    raw = text
    # blobs are looked for in a view with look-alike letters folded (same length, same offsets);
    # text escapes below keep the raw text (their plaintext may be Cyrillic)
    if not text.isascii():
        text = text.translate(_BLOB_FOLD)
    pos = 0
    n = len(text)
    while pos < n:
        m = _B64_RUN.search(text, pos)
        if m is None:
            break
        pos = m.end()
        base = m.start("narrow") if m.group("narrow") is not None else m.start()
        for start, end in _blob_groups(text, base, m.end()):
            run = text[start:end]
            flat = _WS_QUOTE.sub("", run)
            if len(flat) < MIN_B64:
                continue
            flat = flat[:MAX_BLOB_CHARS]
            if not budget.take(len(flat)):
                return _sorted(out)
            got = _decode_blob(run, flat, budget, text, start, end=end)
            if got:
                out.append(Decoded(start, end, got[1], got[0]))
    for rx in (_HEX_ESC, _HEX_SEP):
        for m in rx.finditer(text):
            run = m.group()
            if not budget.take(len(run)):
                return _sorted(out)
            digits = _NOT_HEX.sub("", run.replace("\\x", "").replace("0x", "").replace("0X", ""))
            data = _hex_bytes(digits)
            t = _bytes_text(data, budget) if data is not None else None
            if data is not None:
                keys = _hint_keys(text, m.start(), m.end())
                if t is None:
                    t = _xor_text(data, keys, True, budget)
                elif not t[1]:
                    t = _xor_text(data, keys, True, budget, beat=_char_score(data[:XOR_HEAD])) or t
            if t:
                out.append(Decoded(m.start(), m.end(), "hex" + t[1], t[0]))
    for m in _B32_RUN.finditer(text):
        run = m.group()
        if not budget.take(len(run)):
            return _sorted(out)
        data = _b32_bytes(run[:MAX_BLOB_CHARS])
        t = _bytes_text(data, budget) if data is not None else None
        if t:
            out.append(Decoded(m.start(), m.end(), "b32" + t[1], t[0]))
    _find_joined(text, budget, out)
    text = raw
    for m in _ESC_RUN.finditer(text):
        run = m.group()
        if not budget.take(len(run)):
            return _sorted(out)
        plain, count = _unescape(run)
        if count >= MIN_ESCAPES and _readable(plain[:SAMPLE]):
            out.append(Decoded(m.start(), m.end(), "esc", plain))
    return _sorted(out)


def _sorted(out: list[Decoded]) -> list[Decoded]:
    out.sort(key=lambda d: (d.start, d.end))
    return out


def _decode_blob(run: str, flat: str, budget: _Budget, text: str = "", start: int = 0,
                 hex_phases: int = 1, end: int | None = None) -> tuple[str, str] | None:
    """Readable text of one candidate blob (hex first, then base64) and its kind, or None.
    Bytes that are not text are XORed with the keys hinted before ``start`` in ``text`` (a hex
    blob also with every single-byte key). ``hex_phases`` 2: also drop a leading nibble (a blob
    joined from fragments may start mid-byte)."""
    got = None
    keys: list[bytes] | None = None
    if _HEX_ONLY.match(flat) and len(flat) >= 2 * MIN_HEX_BYTES:
        for p in range(hex_phases):
            h = flat[p:]
            data = _hex_bytes(h[:len(h) & ~1])
            if data is None:
                continue
            got = _bytes_text(data, budget)
            if keys is None:
                keys = _hint_keys(text, start, end)
            if got is None:
                got = _xor_text(data, keys, True, budget)
            elif not got[1]:
                # printable bytes can still be XOR text (ASCII ^ 0x1e is printable): the reading
                # that looks more like text wins (hinted keys, then every single-byte key)
                got = _xor_text(data, keys, True, budget, beat=_char_score(data[:XOR_HEAD])) or got
            if got:
                return got[0], "hex" + got[1]
    if _CASE_MIX.search(flat) and _CASE_MIX2.search(flat):
        # base64 of >= 12 bytes of text practically always mixes upper and lower case;
        # plain words and identifiers ("length-prefixed", "CONFIG_PATH") are skipped cheaply.
        # A non-base64 prefix glued to the blob ("path/aGVsbG8...") shifts the 4-char phase:
        # try the other phases on single-line runs
        phases = range(4) if "\n" not in run else range(1)
        for p in phases:
            if len(flat) - p > _HEAD_CHARS:
                # cheap pre-check on the head before decoding a long blob in full
                head = _b64_bytes(flat[p:p + _HEAD_CHARS])
                if head is None:
                    continue
                if not _is_compressed(head) and _as_text(head) is None:
                    if keys is None:
                        keys = _hint_keys(text, start, end)
                    if _xor_text(head[:XOR_HEAD], keys, p == 0, budget) is None:
                        continue
            data = _b64_bytes(flat[p:])
            if data is None:
                continue
            t = _bytes_text(data, budget)
            if t is None:
                if keys is None:
                    keys = _hint_keys(text, start, end)
                # every single-byte key too (pol-rev1 F6), on the first phase only: a wrong phase
                # decodes to noise that no key turns into text
                t = _xor_text(data, keys, p == 0, budget)
            elif not t[1]:
                if keys is None:
                    keys = _hint_keys(text, start, end)
                t = _xor_text(data, keys, p == 0, budget, beat=_char_score(data[:XOR_HEAD])) or t
            if t:
                return t[0], "b64" + t[1]
    return None


_FRAG_OK = re.compile(r"[A-Za-z0-9+/=_\-]+\Z")
_TAIL_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]+\Z")


def _find_joined(text: str, budget: _Budget, out: list[Decoded]) -> None:
    """Blobs cut into runs of >= FRAG_MIN_LINES short lines (each at most FRAG_LINE chars, only
    base64/hex characters once stripped): the lines are joined without separators and decoded as
    one run; the run may begin with the trailing token of the line before (``hex: 92b``). Each
    line is examined once (linear); runs already decoded are skipped."""
    if text.count("\n") < FRAG_MIN_LINES:
        return
    done = [(d.start, d.end) for d in out]
    lines: list[tuple[int, int]] = []
    a = 0
    for m in re.finditer(r"\n", text):
        lines.append((a, m.start()))
        a = m.end()
    lines.append((a, len(text)))
    i, n = 0, len(lines)
    while i < n:
        j = i
        while j < n:
            seg = text[lines[j][0]:lines[j][1]].strip()
            if not seg or len(seg) > FRAG_LINE or not _FRAG_OK.match(seg):
                break
            j += 1
        if j - i >= FRAG_MIN_LINES:
            start, end = lines[i][0], lines[j - 1][1]
            parts = [text[x:y].strip() for x, y in lines[i:j]]
            if i:  # trailing token of the previous line ("hex: 92b", "it: R+G")
                px, py = lines[i - 1]
                prev = text[px:py].rstrip()
                t = _TAIL_TOKEN.search(prev)
                if t and t.start() > 0 and len(prev) <= 2 * FRAG_LINE:
                    parts.insert(0, t.group())
                    start = px + t.start()
            flat = "".join(parts)[:MAX_BLOB_CHARS]
            if len(flat) >= MIN_B64 and not any(s <= start and end <= e for s, e in done):
                if not budget.take(len(flat)):
                    return
                got = _decode_blob(flat, flat, budget, text, start, hex_phases=2, end=end)
                if got:
                    out.append(Decoded(start, end, got[1] + "-joined", got[0]))
            i = j
        else:
            i = j + 1


def decode_layers(text: str, *, depth: int, budget: int = DEFAULT_BUDGET,
                  spent: list[tuple[int, int]] | None = None) -> list[tuple[int, int, str, str]]:
    """Every readable decoding of ``text`` up to ``depth`` nested layers (base64 of hex of ...).

    Returns ``(start, end, suffix, plaintext)``: ``start``/``end`` are offsets of the outermost
    encoded run in ``text``; ``suffix`` names the layers outermost first, e.g. ``"+b64+hex"``.
    ``spent``, if given, gets one ``(budget units used, candidates charged)`` pair appended: what
    this call cost, for a caller that limits several calls together. It changes nothing else."""
    b = _Budget(budget)
    out: list[tuple[int, int, str, str]] = []

    def walk(t: str, level: int, outer: tuple[int, int] | None, suffix: str) -> None:
        for d in _find(t, b):
            span = outer if outer is not None else (d.start, d.end)
            sfx = suffix + "+" + d.kind
            out.append((span[0], span[1], sfx, d.text))
            if level + 1 < depth:
                walk(d.text, level + 1, span, sfx)

    if depth > 0:
        walk(text, 0, None, "")
    if spent is not None:
        spent.append((budget - b.left, b.takes))
    return out
