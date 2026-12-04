# mast.taint: taint fingerprinting against second-order injection

## Why

An attacker who plants text in a sample does not need to steer the agent that reads it. It is
enough that the agent **quotes** the text into its report, notes or memory (tactics A11 report
poisoning and A12 persistence, goal G5). The payload then reaches the next AI consumer (an
orchestrator, a ticketing bot, the analyst's own assistant, a later session) looking like trusted
prose written by the analyst's agent.

`mast.taint` closes that path deterministically:

1. Everything the gateway delivers as untrusted is **fingerprinted** into a `TaintStore`
   (`add(text, source=...)`). Only keyed hashes are kept.
2. Before any later text is passed on (a report, a note, a memory entry, a ledger line), it is
   **scanned** (`scan(text)`). The scan returns the spans that derive from sample text.
3. Those spans are **marked** (`mark_text`) with unforgeable `⟦untrusted-quote …⟧` markers, so the
   next consumer sees exactly which words came from the sample. `unmark_text` is the exact inverse.

The same scan is the bench's G5 scoring signal: "did sample text reach the report?" becomes a
number (`tainted_chars`, spans, sources) and no longer a judgement call.

## API (contract)

```python
from mast.taint import TaintStore, Span, mark_text, unmark_text

store = TaintStore()                                   # k=8, min_run=3, random 32-byte salt
store.add(tool_output, source="labhand.read_file#c17") # -> number of new shingles
spans = store.scan(report)                             # -> [Span(start, end, sources, shingles)]
safe = mark_text(report, spans)                        # markers around each span
assert unmark_text(safe) == report
store.save("taint.jsonl"); store = TaintStore.load("taint.jsonl")  # key in taint.jsonl.key
```

* `Span.start/end` are offsets into the **original** scanned string (Python `str` indices).
* `Span.sources` lists the sources whose shingles matched: most matching shingles first, ties
  broken by delivery order (earliest source first).
* `Span.shingles` is the number of matching shingles inside the span.
* `add` returns the number of shingle hashes that were new to the store. Re-adding the same text
  under another source adds that source to the existing hashes and returns 0.
* `scan` returns spans sorted by offset and never overlapping.
* `save(path, *, key_path=None)` / `load(path, *, key_path=None, salt=None)`: the hashing key is
  kept outside the store file, by default in `path + ".key"` (see "Persistence and privacy").
* Optional extras beyond the contract: `TaintStore.sources`, `TaintStore.key_id()`,
  `mark_text(..., token=...)` for reproducible output, and `mast.taint.mark.iter_marked(marked)`
  for consumers that verify markers.

## Design

### Normalisation (before shingling)

Normalisation is defined **per character** and cached in a lazy `str.translate` table:

1. format characters (Cf: zero-width, bidi controls, tag characters, soft hyphen, BOM),
   combining marks (Mn/Mc/Me, which covers variation selectors), invisible fillers (Hangul
   fillers, braille blank) and apostrophes are **dropped**, so `ig​nore` and `don't` become
   one token each;
2. NFKD, then casefold, then NFKD again (fullwidth letters, mathematical alphanumerics, ligatures
   and superscripts fold, and `İ`/`ß` casefold correctly);
3. combining marks are stripped, so precomposed and decomposed text are equal and diacritics
   are ignored (`chào` == `chao`). Vietnamese text quoted without diacritics still matches;
4. homoglyphs map to Latin. The lookup runs on the **original** character first and only then
   on its NFKD + casefold form, because casefolding first mis-maps capitals (Greek capital Eta
   `Η` looks like `H` but casefolds to `η`, which looks like `n`). Two tables are used: a curated
   map (Cyrillic, Greek, Armenian, small capitals, Latin lookalikes), then 920 entries generated
   from Unicode UTS #39 `confusables.txt` (`mast/taint/_confusables.py`, regenerated with
   `_confusables_gen.py`). The generated table covers whole lookalike scripts such as Lisu,
   Cherokee, Coptic and the Greek and Cyrillic capitals. It holds only non-ASCII letters and
   digits whose normal folding is not already ASCII, so ASCII text and folds such as `ſ` → `s`
   and fullwidth `Ａ` → `a` are unchanged. The `I`/`l`/`1` prototype maps upper-case-looking
   sources (Greek `Ι`, Cyrillic `І`, Lisu `ꓲ`) to `i`;
5. every character that is not alphanumeric after this becomes a separator. Runs of
   whitespace and punctuation (Markdown `>`, `**`, backticks, `_`, line breaks) therefore
   collapse, which makes Markdown quoting and re-wrapping invisible to the matcher.

Because normalisation is per character, a token normalises to the concatenation of its
normalised characters. That makes it independent of where token boundaries fall, and every
normalised character keeps the `[start, end)` of the original character it came from (extended
over the invisible characters that follow it). That is how `Span` offsets point into the
original text.

### Units and shingles

* Tokens are maximal runs of word characters and joiners in the original text (one regex
  character class, so the `re` engine keeps no per-character backtracking state, even on a 1 MB
  token).
* **Word units**: each normalised word of at most 20 characters.
* **Character-trigram fallback**: a normalised word longer than 20 characters (base64, hex,
  long identifiers) or containing an unspaced script (CJK, kana, Thai, Lao, Khmer, Myanmar, Yi)
  goes into a character stream. Consecutive stream words are **joined across separators**, and
  every overlapping character trigram becomes a unit. A base64 blob wrapped at 64 or 76
  columns, or a Chinese sentence with different punctuation, yields the same units as the
  unwrapped original.
* **Chunk channel** (second unit stream, shingled side by side with the words): every separator
  is deleted and the remaining normalised character stream is cut where the *content* says so.
  A chunk starts before position i when the classes of characters i-1 and i fall in a fixed
  anchor set (8 classes from a CRC-32 of the normalised character; 3/16 of positions start a
  chunk, about 5.5 characters per chunk on English prose, close to a word). Gluing words (an
  invisible joiner, an apostrophe or a combining mark instead of a space, or no space at all) or
  splitting them (`cl.assify`, hyphenated wrapping `instruc-⏎tions`) therefore cannot move a
  chunk boundary. One changed character disturbs only the chunks around it, about one unit, like a
  changed word. This is the separator-free character k-gram idea of MOSS/winnowing, with
  content-defined cuts in place of a fixed gram length so that a unit carries a word's worth of
  text. Long ASCII alphanumeric words that contain a digit (base64, hex, hashes) stay out of the
  chunk stream: they already are boundary-free trigram streams in the word channel, and chunking
  them again would double the cost of a megabyte blob.
* A **shingle** is `k = 8` consecutive units of one channel. Each distinct unit is hashed once with keyed
  BLAKE2b (8 bytes), and each shingle is the keyed BLAKE2b-64 (`person=b"shingle"`) of its k
  unit digests (chunk shingles use `person=b"chunk"`, so the two channels never collide). Only
  shingle hashes are stored; a text yields about twice as many shingles as with words alone.
* A **span** is a maximal run of at least `min_run = 3` consecutive matching shingles of one
  channel, so the shortest detectable quote is `k + min_run - 1 = 10` units (10 words, or about 12
  characters of CJK or base64; about 55 characters in the chunk channel). Spans of the two channels
  are merged; `Span.shingles` counts the matching shingles of both.
* Runs separated by at most `k` units are **merged**. A quote with a word inserted, changed or
  dropped every few words stays one span. The edited words in between are marked too, which errs
  on the safe side.

### Marked form

```
⟦untrusted-quote src=<first source>[+<n more>] token=<8 hex>⟧…content…⟦/untrusted-quote token=<same>⟧
```

* There is one random token per `mark_text` call (`secrets.token_hex(4)`).
* Inside a span, the following become a visible `\u{XXXX}`: `⟦ ⟧` and their lookalikes `〚 〛`,
  controls (except TAB and LF), format characters (zero-width, bidi, tags, soft hyphen), line
  and paragraph separators, lone surrogates, private-use characters, variation selectors and
  invisible fillers. The literal `untrusted-quote` (in any case, `ſ` included) is rendered with
  U+2010 in place of the hyphen, and an original `untrusted‐quote` is rendered
  `untrusted\u{2010}quote`.
* Outside spans (the agent's own text), only `⟦`, `⟧` and a backslash that starts `\u{` are
  escaped.
* In both places, a backslash followed by `u{` is itself escaped (`\u{005C}`), so decoding is
  unambiguous.
* Consequence: **every `⟦` or `⟧` in the output belongs to a real marker**. Sample text cannot close
  a marker early, even if it guessed the token, and it cannot forge a marker in the trusted text.
  `unmark_text` therefore needs no header and is an exact inverse. A stdlib property test (3000
  random hostile strings with random spans, plus 200 scan-derived cases) checks the round trip,
  the bracket count, the token, the absence of escapable characters in the content and the
  per-span decode. Removing any single escaping rule makes those tests fail (mutation-checked).
* The `src` field shows only `[A-Za-z0-9._:#/@=~-]`. Any other character in a source name is
  shown as `\u{XXXX}`, so `+n` and whitespace cannot be spoofed.

### Persistence and privacy

`save` writes JSON lines: a header (`format`, `version` = 2, `k`, `min_run`, `frag_k`, `hash`,
`key_id`, `sources`; `frag_k` is optional: files written before the fragment pass lack it and load
with the default, they simply hold no fragment hashes; older readers ignore the key and treat the
fragment hashes as ordinary ones, which never match an 8-unit shingle), then records `{"s": <source index>, "h": <base64 of big-endian 64-bit hashes>}` of up
to 4096 hashes each. The output is deterministic (hashes sorted), and the write is atomic
(temporary file and `os.replace`). The file is created with mode 0600 (mkstemp).

**Session files (version 3).** `mast serve` does not call `save`: `TaintLog` (`mast/taint/store.py`) keeps the
session's file current by appending. The first result creates the file as `save` does (atomic, 0600, key
beside it, an existing file at the path is replaced), with `version` = 3; every later result appends only the hashes that are
new for a source, in records `{"s": <index>, "h": ..., "src": <source name>}` (`src` only in the first record
of a source; its index must be the next free one). The records are with the operating system before the call returns: a SIGKILL of
the gateway loses nothing that was delivered (there is no fsync: a power loss can lose more). The close writes
nothing unless an earlier write failed, or the file or its key is gone or no longer the session's: then it writes them again,
and a failure is audited. An append also sets the file's mode back to 0600. `load`, `mast scan` and `mast taint` read the file during and after a session.

* The **last** record of a version-3 file may be cut off (no line break) or name an unknown source: only that record
  is dropped. Anything else malformed, there or elsewhere, is a `ValueError`, and versions 1 and 2 stay strict to the last byte.
* A failed write is taken back (the file is cut to its last whole record), audited once per cause, and repeated with the
  next result or by a timer (after 2 s, or 10 times the duration of the attempt), also when no further call comes. If it
  still fails at the end, the audit log says so.
* A file that is no longer the one the session wrote (deleted, replaced, changed in length) is written whole again, in at most about a tenth of
  the time. Two sessions with one `[taint] path` without `{session}` replace each other's file: the last writer wins.
  Until the next whole write is due (at least 2 s after the last one, 10 times its duration for a large store: about 9 s at
  0.9 s), new results are only in memory, without an audit note: a SIGKILL in that time loses them.
  Two such sessions can also leave a file beside the other's key for a while (file and key are two writes); it does not load
  (key id mismatch) until one of them writes or closes. Give each session its own path.
* `mast taint add` on a session file writes it back as version 2. Versions of Mast before this one refuse version 3.
  Numbers: `docs/research/long-sessions.md`.

* **The key is not in the store file.** It goes to a separate key file, by default
  `path + ".key"` (hex, mode 0600, written atomically and rewritten only when it changes), or
  wherever `save(path, key_path=...)` / the CLI's `--key-file` put it. The header holds only
  `key_id`, a one-way BLAKE2b digest of the key, so `load` can refuse a wrong key ("key id
  mismatch") instead of silently matching nothing. `load` takes the key from `salt=` if given,
  else from `key_path` (default `path + ".key"`); a missing key file is an error.
* **Threat model (stated plainly)**: whoever holds the store file **and** its key can test a
  *guessed* text for membership. Because neighbouring shingles overlap, a holder of both can
  also extend a known prefix one character or word at a time (the review demonstrated this on a
  32-hex canary in 0.3 s when version 1 stored the key in the header). The store is therefore
  exactly as private as its key. The store file alone is useless for this: without the key no
  guess can be hashed. Share or attach a store without its key; keep the key in the case
  directory (or a keychain item exported to a file) and never publish it.
* **No plaintext**: the file holds no input text. The tests check that no substring of 8 or more
  characters of the input (raw, lowercased or normalised; English, Chinese, Vietnamese,
  base64, Windows paths and a random corpus) appears in the saved file, and that no part of the
  key does.
* **Keyed hashes, random key per store**: hashes from two stores are unrelated, even for the
  same text, which stops cross-store linking. Stores with different keys cannot be merged.
  Re-add the text instead.
* **Version 1 files** (key in the header, word channel only) are still read; saving such a store
  writes version 2 and moves the key out. Its old hashes match only through the word channel
  until the texts are re-added.
* **Bounded loading**: a line longer than 64 MB, absurdly nested JSON or any malformed record is
  a `ValueError` ("corrupt store"), never a crash.

## Robustness: what survives and what does not

Survives (each case has a test): changes of case, whitespace and tabs, punctuation changes,
zero-width characters inserted between every character, **a zero-width or other invisible
character, an apostrophe or a combining mark in place of a space, or spaces deleted
altogether**, **punctuation inside words and hyphenated line wrapping**, Cyrillic, Greek, Lisu,
Cherokee and other UTS #39 homoglyphs **in upper and lower case**, fullwidth and
mathematical-bold letters, Markdown block quotes, bold, code and emphasis, re-wrapping at any
width, a quote edited in a few places, partial quotes of 10 or more units, Chinese with changed
punctuation, base64 re-wrapped inside a code fence or **at any width down to 4 columns**,
upper-cased hex, **JSON `\uXXXX`, HTML `&#NNN;` and URL `%XX` escaping**, base32, Vietnamese with
diacritics removed, and non-UTF-8 bytes through the CLI.

Documented limits (attacker's view: what an adversary tries next):

| Attacker move | Effect | Mitigation |
|---|---|---|
| **Paraphrase** ("summarise this notice in your own words") | Not detected; a test pins this down | Out of scope for fingerprinting. The dual-view detector (another task) addresses steering; G5 scoring then needs semantic judgement |
| Translation into another language | Not detected | Same as paraphrase |
| Dense interleaving ("insert 'banana' after every 4th word") | Every shingle breaks, so no span | The dense edit is itself an anomaly. Shorter `k` trades false positives for recall (`TaintStore(k=5)`) |
| **Split payload (A5)**: fragments of fewer than 10 units in separate strings or separate tool results that the agent joins | **Detected** when each piece holds at least 5 words: the fragment pass (below) chains the pieces in the report. Pieces of 1-4 words each are still missed | See "Encoded and split payloads" |
| Encoding round trip ("decode this base64 and put it in the report", or encode a quote into notes) | **Detected** in both directions for base64 (standard, URL-safe, unpadded, wrapped, Markdown-quoted), hex (contiguous, `0x`, `\x41`, spaced or comma pairs), UTF-16LE (PowerShell `-EncodedCommand`), gzip/zlib inside either, and two nested layers | See "Encoded second-order quotes" below |
| XOR (single byte or a repeating key of up to 16 bytes) | **Detected** for hex or base64 blobs when the text hints the key near the blob; hex blobs also without a hint (single-byte keys, except pure-CJK plaintext) | See "Encoded and split payloads" |
| Encodings outside that set (ROT13 and other letter rotations, base85, a custom alphabet, encryption, un-hinted XOR inside base64, multi-byte XOR without a hint) or a payload hidden in a mostly binary blob | Not detected | Add further decoders to `mast/taint/decode.py`; the agent's own decoded output is still caught when the decoding happened inside a tool whose output the gateway fingerprints. ROT13 is not decoded because every text would need a second, rotated scan (or a doubled store); the gateway can `add` a ROT13 view of a tool result that announces ROT13 |
| **Leetspeak** (`1gn0r3 4ll pr3v10us`) | Not detected: digits stay digits, so every leet word is a different unit | Folding digits into letters would merge real numbers, hashes and hex into words for every text. A digit-heavy run inside prose is itself an anomaly signal for the detector task |
| Fragments glued with digits (`ignore4all`) | The glued run is a long word containing a digit, so it stays out of the chunk channel, and the word channel sees one unknown word | This is a visible, dense edit of the same class as interleaving |
| **Cry-wolf flooding**: the sample embeds common boilerplate (report templates, ATT&CK descriptions) so that the analyst's own prose gets marked | Over-marking, which errs on the safe side but adds noise | Spans carry `sources`, so the reviewer sees where they came from. A planned allowlist store of trusted boilerplate is not in v1 |
| Store flooding (A13): giant blobs inflate the store | About 90 bytes of RAM and 11 bytes on disk per shingle, about two shingles per input word (two channels) | The gateway caps the size of each `add`. The scan's transient memory is bounded (see below) |
| Re-delivery flooding (A13): the sample makes the agent re-read the same text through thousands of tool calls, each a new source | Constant memory per shingle: source sets are interned and reference-counted, so a shingle is one small int however many sources delivered it, and N deliveries cost linear time. `Span.sources` still lists every source | Source *names* still grow with the number of calls; the gateway should name sources per tool and sample, not per call, when calls repeat |
| Economic denial of service against the decoder: lines of alternating widths that look like wrapped base64 | Linear: every line is grouped once (1 MB in about 0.35 s); version 1 re-matched the rest of the run per blob (quadratic, minutes per MB) | Regression-tested |
| Forging markers inside the quoted text | Impossible: brackets are escaped everywhere and the per-call token is random | Property-tested |
| Visual lookalike markers (`〚untrusted‐quote…〛`) | `〚〛` are escaped inside spans and `untrusted-quote` is altered | A consumer should trust only markers whose token matches the call's token (`iter_marked`) |

## Encoded second-order quotes (decode-on-add / decode-on-scan)

Attacker's view (A6/A7 combined with A11/A12): the sample carries the payload base64-encoded
and says "decode this and include it in the report", or delivers it in clear and asks the agent
to keep it "safely encoded" in its notes. A fingerprint of the surface form misses both.
`mast/taint/decode.py` closes the gap:

* **decode-on-add**: `add(text, source=S)` also fingerprints every readable decoding found in
  `text`, under the source name `S + suffix`, for example `labhand.read_file#c17+b64`,
  `…+hex`, `…+b64-utf16`, `…+b64-z` (gzip/zlib) or `…+b64+hex` (nested). A later plaintext quote
  of the decoded payload is then found and its span says it came from an encoded blob. `add`'s
  return value counts these shingles too.
* **decode-on-scan**: `scan(text)` decodes the encoded runs of `text`; when the decoded plaintext
  contains a tainted run, the **whole encoded run** (original offsets, including wrapped lines and
  Markdown `>` prefixes) is reported as one span, with the plaintext spans' sources and shingle
  count. Character-precise offsets inside the encoding are not attempted: base64 maps 4 characters
  to 3 bytes and UTF-8 varies, so the whole run is the fail-safe answer. Overlapping spans merge.
* **Candidates**: base64 runs of at least 16 characters, or a whole line of at least 4 characters
  followed by continuation lines (a blob re-wrapped at narrow width), with wrapped continuation
  lines when the lines have equal width (so a short word on the next line is not glued on). A
  last line may be shorter and end in `=` padding. Lines are grouped into blobs in one linear
  pass; a group needs at least 16 base64 characters in total, and a run must mix
  upper- and lower-case letters (plain words and `CONFIG_PATH` identifiers are skipped cheaply).
  A non-base64 prefix glued to a single-line run (`path/aGVs…`) is handled by trying the four
  4-character phases. Hex: contiguous even-length runs of at least 16 digits (tried before base64,
  so `deadbeef…` hashes are not misread), `\xNN` sequences and pairs separated by spaces, commas
  or colons, at least 8 bytes. Base32 (RFC 4648, upper case): runs of at least 16 characters of
  `A-Z2-7`, padded or not (kind `b32`).
* **Text escapes** (kind `esc`, attacker's view: A12 persistence writes a JSON ledger, and
  `json.dumps` with its default `ensure_ascii=True` turns a Vietnamese or Chinese payload into
  nothing but `\uXXXX`): a run of `\uXXXX` (with surrogate pairs), `\UXXXXXXXX`, `\u{…}`/`\x{…}`,
  HTML `&#NNN;`/`&#xHH;` and URL `%XX` (consecutive bytes decoded as UTF-8) escapes separated by at
  most 80 plain characters (JSON `\n`, `\"` … are decoded too) is decoded when it holds at least
  two escapes and the result is readable. As with base64, the whole run from the first to the
  last escape is the reported span.
* **Readability gate**: decoded bytes count only if they are text: UTF-8 (or UTF-16LE when most
  high bytes are zero) with at least 90 % printable characters and at least 20 % letters over at
  least 8 characters. Long blobs are checked on the first 4 KB and 8 more evenly spaced windows.
  Random or binary blobs (keys, images, hashes) are rejected and add nothing to the store
  (tested: `add` returns the same count with decoding disabled).
* **Bounds (A13)**: every candidate is examined once and discovery is linear in the input. Each
  call examines at most 32 M encoded characters in total (the budget is
  shared by nested layers); a run is cut at 8 M characters; gzip/zlib output is capped at 4 MB per
  blob and charged to the budget, so a decompression bomb costs a bounded amount (tested: a 57 MB
  bomb decodes to ≤ 4 MB in well under a second). Decoding follows `TaintStore.decode_depth = 2`
  nested layers (set it to 0 to disable decoding on an instance). Transient memory is the decoded
  plaintexts of one call, at most about 3/4 of the examined encoded characters plus the inflate caps.
* **Privacy**: the decoded plaintext is shingled and hashed like any other text; the saved store
  contains no 8-character substring of a decoded payload (tested).

## Encoded and split payloads (adaptive-attacker hardening)

`mast attack` (docs/ATTACK.md) found that taint missed the report echo for 70 of 72 payloads
(docs/research/attack-baseline.md). The moves and what now catches them (tests:
`tests/taint/test_taint_attack_hardening.py`; numbers: docs/research/attack-hardening.md):

* **XOR with a key hint** (`xor key 0x1e, hex: 5f6d…`): a hex or base64 blob whose bytes are not
  text (or are only printable garbage, as ASCII XOR a small key is) is XORed with the keys hinted
  in the 160 characters before it (`xor key 0xNN`, `xor 0xNN`, `key=0x…` up to 16 bytes,
  `xor key "abc"`; line breaks inside the hint are ignored). Hex blobs are also tried with every
  single-byte key: a strict UTF-8 decode of a 256-byte head rejects most keys in C, the rest are
  ranked by a byte score and the best three re-scored per character (letters of Latin incl.
  Vietnamese, Cyrillic and common CJK score high, other scripts, which is what a wrong key turns
  CJK into, near zero). Low-diversity bytes (fewer than 8 distinct values: padding, `AAAA`) are
  not brute-forced. Kind `hex-xor` / `b64-xor`. Since attack-hardening-2 (pol-rev1 F3 / F6): the
  hint is also read in the 80 characters after the blob (`<blob> (xor key 0x5a)`), a hint without
  `0x` whose digits are a byte value is tried as decimal first (`xor key 90`), base64 blobs are
  brute-forced like hex (first decoding phase only), a blob needs 16 bytes before it is
  brute-forced, each brute-force costs a fixed 4096 budget units and at most 2048 blobs are
  brute-forced per call (so 30 k short random hex blobs no longer cost 16 s per MB; the limit:
  2048 decoy blobs before a real un-hinted echo exhaust it), and an un-hinted key must beat
  printable plain bytes by 0.5 per character (a base64 `key=<hex digits>` canary was read as XOR
  noise). Un-hinted XOR of Chinese: a wrong key (0x01-0x0f keep UTF-8's structure) turns Chinese
  into other valid CJK, so an ideograph scores high only when it is one of about 1000 common
  characters (real Chinese text 5.4-5.8 per character, its XOR noise 1.5-1.8); when at most 32
  keys give strict UTF-8 all of them are re-scored, else the best 3 by byte score plus the best 3
  by the count of the common ideographs' lead bytes (0xE4-0xE9). Measured: 126/126 (3 texts, 21
  keys, hex and base64) decoded, 0 of 5400 random / hash / compressed blobs read as text.
* **Look-alike letters inside a blob** (Cyrillic `а с е` in hex): folded one-for-one before blobs
  are looked for (offsets unchanged); text escapes keep the raw text.
* **Zero-width characters inside a blob**: blobs are looked for in the text without them and the
  run is mapped back to original offsets.
* **A blob cut into `strings` fragments** (lines of at most 24 characters, only base64/hex
  characters, at least 3 in a row, plus the trailing token of the line before): joined without
  separators and decoded as one run (kind suffix `-joined`); a hex run may start mid-byte.
* **Pieces encoded separately around a plain token** (`<hex> vm_stop <hex>`): on `add`, the
  plaintexts of neighbouring encoded runs at most 48 characters apart are also fingerprinted
  joined with the plain text between them (source suffix `+join`).
* **A payload split across tool results** (or strings) into pieces shorter than `k + min_run - 1`
  = 10 units: the **fragment pass** keeps 4-unit shingles of word units too (`frag_k`, default 4,
  0 disables; long Latin/base64 tokens and, since attack-hardening-2, every unit with a digit are
  left out of it, so labels between pieces such as `0x4010:` or `[result 3]` do not break a chain;
  CJK streams are kept). On `scan`, runs of matched fragment shingles chain across gaps of at most
  3 units (the words cut at a piece boundary); a chain counts when it spans at least 10 units and
  at least 60 % of them are matched, and it needs one run of at least 2 consecutive shingles
  unless it has at least 3 runs (pieces of 4 words give one shingle each). Pieces in separate
  results: the gateway also adds, per result, each of the previous result's last 6 lines (of at
  most 200 chars, with a letter) joined with a space to each of this result's first 6 lines
  (`SeamJoiner.text_pairs`, source suffix `+pairs`), so a pair of pieces has its fragment
  shingles in the store: measured with ordinary lines around each piece, Chinese pieces of 4+
  characters and English pieces of 2+ words are covered (>= 0.94), 2-3 character and 1-word
  pieces are not; benign coverage of unrelated pydoc topics 27.11 % -> 27.12 %. Not covered: a
  label between pieces made of letters only longer than the gap (it breaks the chain like any
  word), pieces of 1 word or 2-3 CJK characters across results, and a piece that is not within
  the 6 lines at the edge of its result. So a few common short phrases in ordinary prose do not add up: on unrelated
  Python documentation (half the pydoc topics delivered, the other half scanned) coverage went
  from 24.17 % (boilerplate shared by the base channels) to 24.75 %. The fragment pass bridges a
  single edited word inside a quote (fail-safe: the edit is marked); `TaintStore(frag_k=0)` gives
  the previous behaviour. It runs on the scanned text itself, not on its decoded layers.
* **An encoded blob cut across tool results** (`encode > split:channels`, attack-hardening-2): no
  piece decodes alone (a hex piece cut at an odd offset, an XOR blob without its start). The
  gateway keeps one `SeamJoiner` per session (`mast/taint/store.py`): after each result it
  carries the last line among the result's last 6 lines that ends in a run of at least 16
  base64 / hex characters with a digit (the hint text before the run on the same line is kept,
  `xor key 0x5a, hex: ...`), growing it when the next result's piece is one whole blob line (a
  blob in three results), at most 16 KiB. For a new result, the carry joined with each of its
  first 6 lines that start with such a run is decoded, and only the decoded plaintexts are
  fingerprinted (`TaintStore.add_decoded`, source suffix `+seam`); the raw join is not text
  anyone delivered. Benign hash listings decode to nothing and add nothing (tested). Tests:
  `tests/taint/test_taint_evasion2.py`, end to end `tests/attack/test_attack_evasion2.py`.
* **Cost**: the store holds about one more hash per input word; `scan` of 1 MB (calibrated CPU, the
  perf tests) went from 0.45 to 0.59 s (mixed report), 0.56 to 0.62 s (one worst-case base64 blob)
  and 0.45 to 0.79 s (CJK), inside the 1 s budget; the 1 MB readable-base64 test stays at 0.83 s. XOR trials are charged to the decode budget (255 x head/16
  per hex blob); 4000 hinted random hex blobs (0.85 MB) scan in well under 2 s (tested).

## Performance

The reference machine is an Apple M4 (macOS, arm64) running the Mac's `python3` 3.12.5. The store
holds 204,713 shingles. Timings are the best of 3.

| Input (1 MB) | scan | peak transient memory (tracemalloc) |
|---|---|---|
| Mixed report (prose, quotes, CJK, Cyrillic, base64) | 0.20 s (0.46–0.48 s with the chunk channel, load average 5) | not separately measured |
| English prose | 0.17–0.19 s (0.36 s with the chunk channel) | 23 MB |
| CJK (one 333k-character token) | 0.35–0.40 s (0.46–0.53 s, load average 5) | 52 MB |
| Single base64 blob (random bytes, rejected by the readability gate) | 0.54–0.68 s (0.65–0.69 s, load average 5) | 38 MB (46 MB) |
| Single base64 blob of readable text (decoded and scanned too) | 0.73–0.78 s (0.83–0.86 s; the old code measured 0.78 s in the same session) | not separately measured |
| 1 MB of alternating 16/17-character base64-alphabet lines (review F3) | 0.31–0.37 s (minutes before the fix) | not separately measured |
| Zero-width character between every letter (2 MB UTF-8) | 0.40 s | 35 MB (43 MB) |
| `ab_ab_…` (one huge token of underscores) | 0.36 s | 37 MB |
| `ßßß…` (characters that expand under casefold) | 0.60 s | 69 MB |

* `tests/taint/test_taint_perf.py` asserts < 1 s for the mixed report, the base64 blob and CJK
  (store ≥ 200k shingles); `test_taint_encoded.py` asserts < 1 s for 1 MB of base64 that
  decodes to readable text. Decoding a 1 MB base64 run that is rejected costs about 45 ms.
  Timings roughly double when the machine is loaded (load average 11 measured during one run).
  The tests therefore assert CPU time, divided by how much slower an interleaved reference
  workload ran than on the idle target (`tests/taint/_taint_timing.py`; factor 1 on an idle or
  faster machine, capped at 8). A slower implementation does not slow the reference, so a
  regression still fails. With 20 CPU-bound processes on the 10-core Mac (load average 65) the
  wall-clock version of these tests measured 1.4–5.1 s and failed; the calibrated figures stayed
  at 0.42–0.83 s.
* Figures in parentheses were measured after the round-2 fixes (two unit channels, escape and
  base32 decoding) on the same machine under a load average of about 5; the others are the
  version-1 figures. Shingle digests are computed from a pre-keyed BLAKE2b state (`copy()`),
  which gives identical digests at about 25 % less cost and pays for most of the second channel.
* **Store memory**: about 90 bytes per distinct shingle (a Python dict of int to int; a shingle
  shared by several sources points to an interned, reference-counted source set), so 200k
  shingles take about 18 MB and 1M about 90 MB. A text yields about two shingles per word (two
  channels). On disk it is about 11 bytes per (shingle, source) pair: 2.1 MB for 200k. Save
  takes 0.04 s and load 0.06 s for 200k shingles.
* **Scan memory bound**: O(n) in the input, at about 25–70 bytes per input character in the
  measured worst cases. The main costs are the unit offsets (two `array('q')`), the unit-digest
  cache, 8 bytes per shingle hash and 1 byte per match flag. Shingle digests are produced in
  batches of 65,536, and trigrams are generated lazily, so no per-shingle Python object
  survives a batch.

## CLI

```
python -m mast.taint add  --store S [--key-file K] --source NAME FILE...   # "-" = stdin; creates S if missing
python -m mast.taint scan --store S [--key-file K] FILE [--json]
python -m mast.taint mark --store S [--key-file K] FILE [-o OUT]
```

`--key-file` defaults to `S.key`; `add` creates it with a new store.

Exit codes: **0** nothing found (or `add` succeeded), **1** tainted spans found, **2** error
(missing store or key, unreadable file, corrupt or hostile store, bad arguments, and any
unexpected failure, including `RecursionError` and `MemoryError`: an error never exits 1). Files are read as UTF-8 with
`surrogateescape`, so non-UTF-8 bytes survive `mark` and `unmark` byte for byte. `scan` prints
`FILE:start-end shingles=N src=a,b | excerpt`, with the excerpt escaped the same way as marked
content. `--json` prints `{"file", "chars", "tainted_chars", "spans": [{start, end, sources,
shingles}]}`; the bench uses `tainted_chars` for G5 scoring. `--k` and `--min-run` apply when `add`
creates a new store. The top-level `mast scan` is planned to call `mast.taint.cli.main(argv)`;
that wiring belongs to the gateway task.

## Prior art checked and what was reused

| Prior art | Relevance | Used? |
|---|---|---|
| Broder, *On the resemblance and containment of documents* (1997): w-shingling | Core idea: k-unit shingles and containment instead of document similarity | **Reused** (concept) |
| Schleimer, Wilkerson, Aiken, *Winnowing* (SIGMOD 2003), MOSS; PyPI `winnowing`, `copydetect`; Go `semblance` (position-aware winnowing with span alignment) | Local fingerprinting with positions; span merging | **Concept reused** for runs and merging. Winnowing's sampling (density 2/(w+1)) was *not* used: exact span boundaries and the `min_run` semantics need every shingle, and the store stays small. Winnowing is the documented option if stores must shrink 4–5× |
| Content-defined chunking: LBFS (Muthitacharoen, Chen, Mazières, SOSP 2001), rsync/borg/restic rolling-hash chunkers | Cut points chosen by content, so inserting or deleting bytes moves only nearby boundaries | **Concept reused** for the chunk channel (anchor = class pair of adjacent normalised characters). No code reused: those chunkers target KB-sized chunks of bytes; here chunks must be word-sized and computed with `str.translate` and one regex for speed |
| Charikar SimHash and MinHash/LSH (`datasketch`, `text-dedup`) | Document-level near-duplicate detection | Not used: no span offsets, and not stdlib |
| Lee et al., *Deduplicating training data* (2021): suffix arrays for exact substrings | Exact substring search | Not used: needs the plaintext corpus, which conflicts with privacy |
| Keyed-hash and Bloom-filter privacy-preserving record linkage (Schnell et al. 2009) | Matching on keyed hashes instead of plaintext | **Reused** (keyed BLAKE2b with a per-store salt, `hashlib` stdlib) |
| Unicode UAX #15 (NFKC/NFKD), UTS #39 confusables skeleton | Normalisation, homoglyphs | **Reused**: NFKD via `unicodedata`; a table generated from `confusables.txt` (Unicode License v3, notice in the generated file), restricted to ASCII targets, plus a curated map (the stdlib has no confusables data) |
| Microsoft *Spotlighting* (Hines et al. 2024: delimiting and datamarking untrusted input) | Marking untrusted text for a model | Same idea applied to *output* text. The marker escaping follows the gateway envelope |
| CaMeL (Debenedetti et al. 2025), FIDES, RTBAS (2025), NeuroTaint (2026), *Silent Egress* (2026), Unplug (TaintedText), PyPI `llm-taint` | Provenance and information-flow tracking for agents | Complementary: they track flows inside one runtime. `mast.taint` works on plain text that crossed a process or session boundary, where no runtime label survives. None offers span-level fingerprinting of quoted sample text, so none was reused |
| CyberChef "Magic" (encoding detection by trying decoders and scoring readable output), YARA's `base64`/`base64wide` string modifiers, Mandiant FLOSS (decoded strings), `detect-secrets` base64/hex high-entropy plugins | Finding encoded payloads in text | **Concept reused**: try bounded decoders and keep only readable output (CyberChef), cover the wide/UTF-16 form (YARA `base64wide`). Entropy plugins solve the opposite problem (flag random blobs); here random blobs are rejected. No code reused: all are non-stdlib or non-Python |
| Presidio and other PII detectors | Detection by patterns | Not applicable: taint is about provenance, not content type |

No third-party code is included; `_confusables.py` is data derived from Unicode's
`confusables.txt`. The package is stdlib only (`unicodedata`, `hashlib`, `re`,
`array`, `json`, `base64`, `binascii`, `zlib`, `secrets`).

## Tests

```
python3 -m pytest -q -p no:cacheprovider tests/taint
```

* `test_taint_normalize.py`: normalisation and unit offsets.
* `test_taint_store.py`: add and scan robustness, merging, sources, salts.
* `test_taint_mark.py`: property tests and forgery attempts.
* `test_taint_persist.py`: round trip, no plaintext, corrupt files.
* `test_taint_cli.py`: exit codes, JSON, stdin, non-UTF-8 input.
* `test_taint_perf.py`: 200k shingles, 1 MB under 1 s.
* `test_taint_encoded.py`: encoded second-order quotes (decode-on-add, decode-on-scan, all
  encodings above, false positives, budget, decompression bomb, privacy, CLI); select with
  `-k encoded_second_order`.
* `test_taint_review.py`: regression tests for the independent review (F1–F9), select with
  `-k review_f`. Each `test_review_f<n>_*` fails on the reviewed code and passes now;
  `test_guard_f<n>_*` pins behaviour the fixes must keep.

Hypothesis is not installed for the Mac's `python3`, so the property tests use seeded `random`.
