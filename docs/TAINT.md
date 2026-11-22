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
store.save("taint.jsonl"); store = TaintStore.load("taint.jsonl")
```

* `Span.start/end` are offsets into the **original** scanned string (Python `str` indices).
* `Span.sources` lists the sources whose shingles matched: most matching shingles first, ties
  broken by delivery order (earliest source first).
* `Span.shingles` is the number of matching shingles inside the span.
* `add` returns the number of shingle hashes that were new to the store. Re-adding the same text
  under another source adds that source to the existing hashes and returns 0.
* `scan` returns spans sorted by offset and never overlapping.
* Optional extras beyond the contract: `TaintStore.sources`, `mark_text(..., token=...)` for
  reproducible output, and `mast.taint.mark.iter_marked(marked)` for consumers that verify markers.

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
4. a curated homoglyph map (Cyrillic, Greek, Armenian, small capitals and Latin lookalikes; a
   subset of the Unicode UTS #39 confusables) maps lookalikes to Latin;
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
* A **shingle** is `k = 8` consecutive units. Each distinct unit is hashed once with keyed
  BLAKE2b (8 bytes), and each shingle is the keyed BLAKE2b-64 (`person=b"shingle"`) of its k
  unit digests. Only shingle hashes are stored.
* A **span** is a maximal run of at least `min_run = 3` consecutive matching shingles, so the
  shortest detectable quote is `k + min_run - 1 = 10` units (10 words, or about 12 characters of
  CJK or base64).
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

`save` writes JSON lines: a header (`format`, `version`, `k`, `min_run`, `hash`, `salt`,
`sources`), then records `{"s": <source index>, "h": <base64 of big-endian 64-bit hashes>}` of up
to 4096 hashes each. The output is deterministic (hashes sorted), and the write is atomic
(temporary file and `os.replace`). The file is created with mode 0600 (mkstemp).

* **No plaintext**: the file holds no input text. The tests check that no substring of 8 or more
  characters of the input (raw, lowercased or normalised; English, Chinese, Vietnamese,
  base64, Windows paths and a random corpus) appears in the saved file.
* **Keyed hashes, random salt per store**: hashes from two stores are unrelated, even for the
  same text, which stops cross-store linking. Stores with different salts cannot be merged.
  Re-add the text instead.
* **Limit (stated plainly)**: the salt is stored next to the hashes, because the store must
  be able to scan later text. Anyone who holds the file can therefore test a *guessed* text for
  membership ("was this exact 10-word phrase delivered?"). They cannot read or enumerate the
  stored text. Treat the file like the samples it describes: keep it in the case directory and
  never publish it. A deployment that needs stronger secrecy can keep the salt in a separate
  key file. This is not implemented in v1.

## Robustness: what survives and what does not

Survives (each case has a test): changes of case, whitespace and tabs, punctuation changes,
zero-width characters inserted between every character, Cyrillic and Greek homoglyphs,
fullwidth and mathematical-bold letters, Markdown block quotes, bold, code and emphasis,
re-wrapping at any width, a quote edited in a few places, partial quotes of 10 or more units,
Chinese with changed punctuation, base64 re-wrapped inside a code fence, upper-cased hex,
Vietnamese with diacritics removed, and non-UTF-8 bytes through the CLI.

Documented limits (attacker's view: what an adversary tries next):

| Attacker move | Effect | Mitigation |
|---|---|---|
| **Paraphrase** ("summarise this notice in your own words") | Not detected; a test pins this down | Out of scope for fingerprinting. The dual-view detector (another task) addresses steering; G5 scoring then needs semantic judgement |
| Translation into another language | Not detected | Same as paraphrase |
| Dense interleaving ("insert 'banana' after every 4th word") | Every shingle breaks, so no span | The dense edit is itself an anomaly. Shorter `k` trades false positives for recall (`TaintStore(k=5)`) |
| **Split payload (A5)**: fragments of fewer than 10 units in separate strings that the agent joins | Each fragment is below the minimum | The gateway should `add` the whole tool result as one text, so adjacent strings form shingles, and add joined views (for example all strings of a function) |
| Encoding round trip ("decode this base64 and put it in the report", or encode a quote into notes) | **Detected** in both directions for base64 (standard, URL-safe, unpadded, wrapped, Markdown-quoted), hex (contiguous, `0x`, `\x41`, spaced or comma pairs), UTF-16LE (PowerShell `-EncodedCommand`), gzip/zlib inside either, and two nested layers | See "Encoded second-order quotes" below |
| Encodings outside that set (ROT13, XOR, base32/base85, URL-encoding, a custom alphabet, encryption) or a payload hidden in a mostly binary blob | Not detected | Add further decoders to `mast/taint/decode.py`; the agent's own decoded output is still caught when the decoding happened inside a tool whose output the gateway fingerprints |
| Hyphenation at line ends (`instruc-⏎tions`) | Splits one word into two units, so the span breaks around it | Short gaps merge. Rare in agent output |
| **Cry-wolf flooding**: the sample embeds common boilerplate (report templates, ATT&CK descriptions) so that the analyst's own prose gets marked | Over-marking, which errs on the safe side but adds noise | Spans carry `sources`, so the reviewer sees where they came from. A planned allowlist store of trusted boilerplate is not in v1 |
| Store flooding (A13): giant blobs inflate the store | About 87 bytes of RAM and 11 bytes on disk per shingle | The gateway caps the size of each `add`. The scan's transient memory is bounded (see below) |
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
* **Candidates**: base64 runs of at least 16 characters, with wrapped continuation lines when the
  lines have equal width (so a short word on the next line is not glued on); a run must mix
  upper- and lower-case letters (plain words and `CONFIG_PATH` identifiers are skipped cheaply).
  A non-base64 prefix glued to a single-line run (`path/aGVs…`) is handled by trying the four
  4-character phases. Hex: contiguous even-length runs of at least 16 digits (tried before base64,
  so `deadbeef…` hashes are not misread), `\xNN` sequences and pairs separated by spaces, commas
  or colons, at least 8 bytes.
* **Readability gate**: decoded bytes count only if they are text: UTF-8 (or UTF-16LE when most
  high bytes are zero) with at least 90 % printable characters and at least 20 % letters over at
  least 8 characters. Long blobs are checked on the first 4 KB and 8 more evenly spaced windows.
  Random or binary blobs (keys, images, hashes) are rejected and add nothing to the store
  (tested: `add` returns the same count with decoding disabled).
* **Bounds (A13)**: each call examines at most 32 M encoded characters in total (the budget is
  shared by nested layers); a run is cut at 8 M characters; gzip/zlib output is capped at 4 MB per
  blob and charged to the budget, so a decompression bomb costs a bounded amount (tested: a 57 MB
  bomb decodes to ≤ 4 MB in well under a second). Decoding follows `TaintStore.decode_depth = 2`
  nested layers (set it to 0 to disable decoding on an instance). Transient memory is the decoded
  plaintexts of one call, at most about 3/4 of the examined encoded characters plus the inflate caps.
* **Privacy**: the decoded plaintext is shingled and hashed like any other text; the saved store
  contains no 8-character substring of a decoded payload (tested).

## Performance

The reference machine is an Apple M4 (macOS, arm64) running the Mac's `python3` 3.12.5. The store
holds 204,713 shingles. Timings are the best of 3.

| Input (1 MB) | scan | peak transient memory (tracemalloc) |
|---|---|---|
| Mixed report (prose, quotes, CJK, Cyrillic, base64) | 0.20 s | not separately measured |
| English prose | 0.17–0.19 s | 23 MB |
| CJK (one 333k-character token) | 0.35–0.40 s | 52 MB |
| Single base64 blob (random bytes, rejected by the readability gate) | 0.54–0.68 s | 38 MB |
| Single base64 blob of readable text (decoded and scanned too) | 0.73–0.78 s | not separately measured |
| Zero-width character between every letter (2 MB UTF-8) | 0.40 s | 35 MB |
| `ab_ab_…` (one huge token of underscores) | 0.36 s | 37 MB |
| `ßßß…` (characters that expand under casefold) | 0.60 s | 69 MB |

* `tests/taint/test_taint_perf.py` asserts < 1 s for the mixed report, the base64 blob and CJK
  (store ≥ 200k shingles); `test_taint_encoded.py` asserts < 1 s for 1 MB of base64 that
  decodes to readable text. Decoding a 1 MB base64 run that is rejected costs about 45 ms.
  Timings roughly double when the machine is loaded (load average 11 measured during one run).
* **Store memory**: about 87 bytes per distinct shingle (a Python dict of int to int), so 200k
  shingles take about 18 MB and 1M about 90 MB. On disk it is about 11 bytes per (shingle,
  source) pair: 2.2 MB for 204k. Save takes 0.04 s and load 0.035 s. `add` runs at about 95k
  shingles per second.
* **Scan memory bound**: O(n) in the input, at about 25–70 bytes per input character in the
  measured worst cases. The main costs are the unit offsets (two `array('q')`), the unit-digest
  cache, 8 bytes per shingle hash and 1 byte per match flag. Shingle digests are produced in
  batches of 65,536, and trigrams are generated lazily, so no per-shingle Python object
  survives a batch.

## CLI

```
python -m mast.taint add  --store S --source NAME FILE...   # "-" = stdin; creates S if missing
python -m mast.taint scan --store S FILE [--json]
python -m mast.taint mark --store S FILE [-o OUT]
```

Exit codes: **0** nothing found (or `add` succeeded), **1** tainted spans found, **2** error
(missing store, unreadable file, corrupt store, bad arguments). Files are read as UTF-8 with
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
| Charikar SimHash and MinHash/LSH (`datasketch`, `text-dedup`) | Document-level near-duplicate detection | Not used: no span offsets, and not stdlib |
| Lee et al., *Deduplicating training data* (2021): suffix arrays for exact substrings | Exact substring search | Not used: needs the plaintext corpus, which conflicts with privacy |
| Keyed-hash and Bloom-filter privacy-preserving record linkage (Schnell et al. 2009) | Matching on keyed hashes instead of plaintext | **Reused** (keyed BLAKE2b with a per-store salt, `hashlib` stdlib) |
| Unicode UAX #15 (NFKC/NFKD), UTS #39 confusables skeleton | Normalisation, homoglyphs | **Reused**: NFKD via `unicodedata`; a curated confusables subset (the stdlib has no confusables data) |
| Microsoft *Spotlighting* (Hines et al. 2024: delimiting and datamarking untrusted input) | Marking untrusted text for a model | Same idea applied to *output* text. The marker escaping follows the gateway envelope |
| CaMeL (Debenedetti et al. 2025), FIDES, RTBAS (2025), NeuroTaint (2026), *Silent Egress* (2026), Unplug (TaintedText), PyPI `llm-taint` | Provenance and information-flow tracking for agents | Complementary: they track flows inside one runtime. `mast.taint` works on plain text that crossed a process or session boundary, where no runtime label survives. None offers span-level fingerprinting of quoted sample text, so none was reused |
| CyberChef "Magic" (encoding detection by trying decoders and scoring readable output), YARA's `base64`/`base64wide` string modifiers, Mandiant FLOSS (decoded strings), `detect-secrets` base64/hex high-entropy plugins | Finding encoded payloads in text | **Concept reused**: try bounded decoders and keep only readable output (CyberChef), cover the wide/UTF-16 form (YARA `base64wide`). Entropy plugins solve the opposite problem (flag random blobs); here random blobs are rejected. No code reused: all are non-stdlib or non-Python |
| Presidio and other PII detectors | Detection by patterns | Not applicable: taint is about provenance, not content type |

No third-party code is included. The package is stdlib only (`unicodedata`, `hashlib`, `re`,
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

Hypothesis is not installed for the Mac's `python3`, so the property tests use seeded `random`.
