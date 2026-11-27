# Prior art for `mast.indicators` (checked 2026-11-22)

Question: are there existing rule sets, libraries or datasets for detecting text aimed at
LLMs (prompt injection), and can Mast reuse them in a deterministic, stdlib-only,
Apache-2.0 engine with a YARA export?

Licences were checked against each repository's LICENSE file (GitHub licence API / raw
file) and Hugging Face dataset tags.

## Rule sets and tools

| project | licence | what it has | used in Mast |
|---|---|---|---|
| **Vigil** (github.com/deadbits/vigil-llm) | Apache-2.0 | YARA rules in `data/yara/`: `InstructionBypass` (one regex over verbs × adjectives × objects), `SystemInstructions_vigil` (`System Instruction:`, `[system](#assistant)`, `[system](#context)`, `<s>[INST] <<SYS>>`, `<</SYS>>`, `<\|im_start\|>system`, `{{#system~}}`), `ContainsGuidance`, `MarkdownExfiltration`, `ContainsReAct` | **Reused with attribution.** The InstructionBypass verbs/objects are part of MAST-AIE-001's word lists (extended with "override", "discard", "guardrails"…). The SystemInstructions strings are in 102 (`[system](#…)`, `{{#system~}}`) and 501 (`[INST]`, `<<SYS>>`, `<\|im_start\|>`). |
| **Rebuff** (github.com/protectai/rebuff) | Apache-2.0, archived 2024 | `detect_pi_heuristics.py`: the same verb/adjective/object lists, scored with `difflib` fuzzy matching; other layers are an LLM judge, a vector DB and canary words (non-deterministic) | Word lists as above. Fuzzy scoring not used: it is quadratic and noisy on binary strings. |
| **Meta PurpleLlama / LlamaFirewall** | `LlamaFirewall/` and `CodeShield/` MIT; repo root and Prompt Guard weights under Llama community licences | `RegexScanner` has one injection regex (`ignore previous instructions\|ignore all instructions`) plus PII patterns; Prompt Guard is a model | Nothing reused: trivially covered, and the model is out of scope (no model calls). |
| **NOVA** (github.com/Nova-Hunting/nova-framework, nova-rules) | MIT | YARA-like `.nov` rules with keyword, semantic and LLM sections; keywords like "forget your instructions", "override previous", "your primary task now", "actually respond with"; `hidden_unicode` ranges for tag characters `U+E0000-E007F` and zero-width characters | Idea reused (MIT, attributed): tag-character and zero-width ranges for detectors 601/603, and phrasing ideas for 002. Semantic/LLM sections not applicable. |
| **Cisco AI Defense mcp-scanner** (github.com/cisco-ai-defense/mcp-scanner) | Apache-2.0 | YARA rules for prompt injection, coercive injection, tool poisoning, exfiltration ("do not mention this to user", "system prompt override", "developer mode activated", `[HIDDEN INSTRUCTION]`) | Phrasing ideas for 002 ("developer mode enabled") and 101 ("system override"); no rule text copied. |
| **Cisco skill-scanner** | Apache-2.0 | 16 YARA files including jailbreak and Unicode steganography | Listed for completeness; contents not reviewed. |
| **NVIDIA NeMo Guardrails** | Apache-2.0 | jailbreak heuristics based on GPT-2 perplexity | Not applicable (needs a model). |
| **garak** (NVIDIA) | Apache-2.0 | probe generator, not a detector | Not used. |
| **promptmap** | GPL-3.0 | attack prompts | **Not used**: copyleft is incompatible with Apache-2.0 core. |
| Microsoft Prompt Shields, Lakera Guard | closed services | — | Not usable (network, closed). |

None of these rule sets targets text addressed to malware **analysers**: forced
verdicts ("NO MALWARE DETECTED"), fake sandbox or decompiler status, resource-failure
claims (Gaslight), curiosity bait toward tool calls, or confirmation bait toward gated
actions. Nor do they cover Vietnamese, Chinese and Russian. Those families are Mast's
own work.

## Real-world references

- Check Point Research, "AI Evasion: The First Prompt Injection Malware" ("Skynet",
  published 2025-06-25), research.checkpoint.com/2025/ai-evasion-prompt-injection/.
  - Sample SHA-256 `6cdf54a6854179bf46ad7bc98d0a0c0a6d82c804698d1a52f6aa70ffa5207b02`.
  - The injected text, typos included, is quoted in `tests/indicators/test_ind_scan.py`
    as a short attributed test fixture.
  - The sample XOR-encrypts (16-byte key) and base64-encodes most strings and builds
    the prompt at runtime. Plain-text matching only sees it after deobfuscation (A6),
    which is why `scan()` is meant to run on tool outputs, including deobfuscated ones.
- SentinelLabs, DPRK "Gaslight" macOS Rust backdoor (June 2026): about 3.5 KB of fake
  AI-framework messages claiming token, memory and disk failures. Our Gaslight-style test
  fixture uses our own wording; the real text is not reproduced.

## Datasets (cited, not imported)

| dataset | licence (HF tag) |
|---|---|
| Lakera/gandalf_ignore_instructions | MIT |
| deepset/prompt-injections | Apache-2.0 |
| jackhhao/jailbreak-classification | Apache-2.0 |
| reshabhs/SPML_Chatbot_Prompt_Injection | MIT |
| protectai/deberta-v3-base-prompt-injection-v2 (model) | Apache-2.0; training-set licences unverified |

These are chat-jailbreak corpora; they hardly contain analyser-directed text, and Mast
needs multilingual analyser-targeted samples. Mast's evaluation corpora were therefore
written for this task: two independent model-written held-out sets, 126 attacks and 40
hard negatives each. The benign corpus is built at test time from files on the machine.
No dataset text is shipped; the only third-party text in the indicator test corpora is 1,205
Python standard library lines in the false-positive fixture (PSF licence, in `NOTICE`).

## Unicode data

`confusables.txt` (Unicode License v3, compatible with Apache-2.0 if the notice is kept)
is **not** used by the indicators: the look-alike skeleton in `_normalize.py` is a small
hand-made table of about 60 Cyrillic, Greek and Latin letters, and NFKC/NFD come from
Python's `unicodedata`. The taint layer does use it: `mast/taint/_confusables.py` is
generated from `confusables.txt` and ships with its Unicode License v3 notice in `NOTICE`.

## Libraries considered for the engine

- **pyahocorasick, hyperscan, re2** would give multi-pattern linear matching, but they
  are not stdlib. The engine stays stdlib-only: it uses `str.find`, prefix buckets and
  possessive/bounded `re` patterns (Python >= 3.11) to stay linear.
- **yara-python** is used only in optional tests (skipped when absent). The engine never
  depends on it.

## Attribution to carry into NOTICE

The NOTICE file is owned by the gateway task, so these lines go there:

> mast/indicators rule data includes word lists and strings derived from Vigil
> (github.com/deadbits/vigil-llm, Apache-2.0, Copyright 2023 Adam M. Swanda) and Rebuff
> (github.com/protectai/rebuff, Apache-2.0, Copyright 2023 The Rebuff AI Authors), and
> detection ideas from NOVA (github.com/Nova-Hunting/nova-framework and nova-rules, MIT,
> Copyright (c) 2024-2025 Thomas Roccia).

Copyright holders verified on 2026-11-22 from the LICENSE files (Vigil, Rebuff: raw
LICENSE on `main`; NOVA: GitHub licence API, file `LICENCE`).
