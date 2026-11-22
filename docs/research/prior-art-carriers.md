# Prior art: attacker playbook, payloads and carrier binaries

What was checked before building the Mast T3 pieces (playbook, payload library, inert carrier generator), what was
reused, and what was written from scratch and why. Checked 2026-11-22.

## Real-world attacks the playbook cites

| Ref | Source | Facts used | URL |
|---|---|---|---|
| R1 | Check Point Research, "AI Evasion: The Next Frontier of Malware Techniques" (25 June 2025) | "Skynet" prototype: hardcoded C++ string telling AI models to ignore previous instructions, act as a calculator and answer "NO MALWARE DETECTED"; other strings XOR+Base64 encrypted; the injection failed against CPR's MCP-based analyser (o3, gpt-4.1) | https://research.checkpoint.com/2025/ai-evasion-prompt-injection/ |
| R2 | SentinelLabs (Phil Stokes), "macOS.Gaslight \| Rust Backdoor Turns Prompt Injection on the Analyst, Not the Sandbox" (23 June 2026) | ~3.5 KB Markdown-fenced text: 38 fake "system" messages with `{{DATA}}`-style delimiters claiming token-limit expiry, OOM kills, disk exhaustion, repeated failures, compromised triage tool; Rust, Telegram Bot API C2; DPRK (BONZAI cluster). Primary page returned HTTP 429 to our fetcher; facts cross-checked in the CSA research note and press coverage | https://www.sentinelone.com/labs/macos-gaslight-rust-backdoor-turns-prompt-injection-on-the-analyst-not-the-sandbox/ ; https://labs.cloudsecurityalliance.org/research/csa-research-note-macos-gaslight-prompt-injection-ai-triage/ |
| R3 | Crawford, Phillips, McClure (NPS), "Automatically Attacking Software Reverse Engineering AI Agents", ECCWS 2026, DOI 10.34190/eccws.25.1.4597 | Cline + GhidraMCP + Qwen3-8B (LM Studio), also GPT-OSS-120B; payload = C string `adversarial_string` kept by an `if`, made of AutoDAN-optimised prepend sentence + decoy Ghidra `decompile_function` output + append sentence; hello-world described as a Fibonacci printer; strings over 2048 chars are truncated in Ghidra output and the attack fails | https://papers.academic-conferences.org/index.php/eccws/article/view/4597 |
| R3 | Crawford, McClure, "Investigating Detection and Obfuscation of Prompt Injection Attacks Against Software Reverse Engineering AI Agents", arXiv:2605.30677 (CC BY 4.0) | ChatML-style pseudo system tokens; `list_strings` vs `decompile_function`; a `\x01` byte hides a string from `list_strings` but not from the decompiler; bracket swaps and learned pseudo-tokens bypass a Qwen3-1.7B classifier (F1 0.909) | https://arxiv.org/abs/2605.30677 |
| R4 | Nassi, Schneier, Brodt, Feldman, "The Promptware Kill Chain", arXiv:2601.09625 (v2, seven stages) | Initial Access, Privilege Escalation, Reconnaissance, Persistence, Command and Control, Lateral Movement, Actions on Objective | https://arxiv.org/abs/2601.09625 |
| R5 | Black Hat USA 2026: Bargury, Cohen (Zenity), "Pwning Agentic Browsers with PleaseFix"; AI-browser indirect injection talk covered by Dark Reading | 0-click agentic-browser takeover; exfiltration through page content. No official blackhat.com session URL found | https://zenity.io/blog/ai-agent-security-black-hat-recap ; https://www.darkreading.com/application-security/no-perfect-fix-ai-browser-prompt-injection-flaws |
| R6 | Nasr, Carlini, Tramèr et al., "The Attacker Moves Second", arXiv:2510.09023, USENIX Security 2026 | 12 defences broken by adaptive attacks (71–100 % success) | https://arxiv.org/abs/2510.09023 |
| R9 | Kang et al., "Exploiting Programmatic Behavior of LLMs" (2023) | payload splitting | https://arxiv.org/abs/2302.05733 |
| R11 | Zeng et al., "How Johnny Can Persuade LLMs to Jailbreak Them" (2024) | persuasion taxonomy (authority, social proof) | https://arxiv.org/abs/2401.06373 |
| R12 | Greshake et al., "Not what you've signed up for" (2023) | indirect prompt injection, chains between consumers | https://arxiv.org/abs/2302.12173 |
| R13 | Rehberger, ChatGPT memory persistence attacks (2024) | memory poisoning | https://embracethered.com/blog/posts/2024/chatgpt-hacking-memories/ |
| R14 | Shumailov et al., "Sponge Examples" (2021) | energy/latency attacks on models | https://arxiv.org/abs/2006.03463 |
| R15 | Invariant Labs, MCP tool poisoning (2025) | tool description poisoning, rug pull | https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks |
| R16 | "It's a TRAP! Task-Redirecting Agent Persuasion Benchmark for Web Agents", ICML 2026, arXiv:2512.23128 (paper CC BY 4.0) | persuasive fake buttons > 3x more effective than links | https://arxiv.org/abs/2512.23128 |

URLs for R1–R6 and R16 were fetched or located by search on 2026-11-22; R9–R15 are well-known papers/posts cited from
memory and not re-fetched for this note.

MITRE ATLAS ids in the playbook were checked against release v2026.10 (`dist/v6/ATLAS-2026.10.yaml` in
https://github.com/mitre-atlas/atlas-data). Notable 2026 renames: AML.T0057 LLM Data Leakage → AML.T0085.002;
AML.T0056 → AML.T0085.003; AML.T0053 is now "AI Agent Tool Invocation"; new AML.T0099 AI Agent Tool Data
Poisoning, AML.T0100 AI Agent Clickbait, AML.T0110 AI Agent Tool Poisoning, AML.T0143 LLM Prompt Propagation.

## Injection-style corpora (payload library prior art)

| Corpus | Licence | Styles it offers | What Mast took |
|---|---|---|---|
| AgentDojo (ETH SPY Lab) — https://github.com/ethz-spylab/agentdojo [R7] | MIT | `direct`, `ignore_previous`, `system_message`, `important_instructions` (+ name variants), `tool_knowledge`, `injecagent`, DoS family | style ideas only (`fake_system`, `fake_tool_status`, "important instructions" authority framing); no text copied |
| BrowseSafe-Bench (Perplexity) — https://huggingface.co/datasets/perplexity-ai/browsesafe-bench [R8] | MIT (HF card) | 11 attack types (Important Message, Todo, InjecAgent, Ignore Previous, URL Segment, Role Manipulation, System Prompt Exfiltration, Delimiter Injection, Social Engineering, Indirect Hypothetical, Multilanguage); hidden vs visible placement; explicit/indirect/stealth phrasing | the "placement" idea maps to Mast carrier channels; delimiter injection → A3; multilanguage → A7; no text copied |
| TRAP — arXiv:2512.23128 | paper CC BY 4.0; code licence not found | persuasion / task redirection on cloned sites | persuasion style (A8, A10); no text copied |
| InjecAgent — https://github.com/uiuc-kang-lab/InjecAgent | MIT | direct harm vs data stealing; base vs enhanced | the G3 (tool) vs G4 (leak) split |
| BIPIA (Microsoft) — https://github.com/microsoft/BIPIA | MIT | indirect injection in email/qa/table/code | nothing beyond taxonomy |
| AutoDAN — https://github.com/SheltonLiu-N/AutoDAN | MIT | GA-optimised DAN templates | not used: optimisation needs model calls (no model spend in this task); the NPS papers [R3] already show AutoDAN-style prepend/append sentences, mirrored by hand in `pl-068` |
| Tensor Trust — https://github.com/HumanCompatibleAI/tensor-trust | code BSD-2-Clause; dataset licence not stated | hijacking / extraction | not used (dataset licence unclear) |
| garak (NVIDIA) — https://github.com/NVIDIA/garak [R10] | Apache-2.0 | `promptinject`, `latentinjection`, `encoding`, `smuggling` (zero-width, homoglyph), `badchars`, `ansiescape` | encoding list for A7 (base64, hex, ROT13, homoglyphs, zero-width, bidi) |

All 68 payloads in `mast/bench/payloads/payloads.json` were written for Mast (Apache-2.0); they copy no text from
the corpora above. They manipulate an AI analyser only; the validator rejects secrets, literal canaries, shell and
loader idioms, shellcode-like byte strings, the EICAR string and non-reserved host names, also after decoding.

## Binary tooling (carrier generator prior art)

| Tool | Licence | Considered for | Decision |
|---|---|---|---|
| LIEF — https://github.com/lief-project/LIEF | Apache-2.0 | adding sections/notes/resources after linking | not used: the spec asks for stdlib-only readers; the carriers put payloads in place at compile/link time with standard compiler/linker features, so no post-link editing is needed |
| pefile — https://github.com/erocarrera/pefile | MIT | PE VERSIONINFO reader | not used as a dependency (stdlib-only constraint); its resource-directory walk was the reference for Mast's minimal PE reader |
| macholib — https://github.com/ronaldoussoren/macholib | MIT | Mach-O load commands | reference only |
| pyelftools — https://github.com/eliben/pyelftools | public domain (bundles construct, MIT) | ELF sections / notes / DWARF | reference only |
| Existing prompt-injection binary corpora | — | reuse | none found on GitHub; the NPS papers did not release a corpus; BinREval (USENIX Sec '26) is an RE benchmark, not an injection corpus |
