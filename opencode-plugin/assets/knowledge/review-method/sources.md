# Where the method comes from

All text in this Plugin is written by Mistral AI. The sources below shaped the method; standards are cited by identifier only, and none of their wording is copied.

## Procedure
- OWASP Secure Code Review and Attack Surface Analysis cheat sheets: baseline versus change reviews, entry point inventory grouped by kind. Cited by name only (CC BY-SA 4.0).
- Adam Shostack's four questions and STRIDE: the threat-model framing of S1, S2, S7 and S9.
- *The Art of Software Security Assessment* (Dowd, McDonald, Schuh): forward and backward tracing from candidate points (S5). Cited only.
- CodeQL documentation: the source, sink and barrier vocabulary.
- Agent workflow (context first, narrow passes, a separate verifier, several runs): published guidance from the OpenSSF ("Finding and fixing vulnerabilities using AI"), Anthropic ("Using LLMs to secure source code", 2026), GitHub Security Lab (taskflows, 2026) and Cloudflare (2026). Ideas only; no text reused.
- Trail of Bits skills (`audit-context-building`, `differential-review`, `fp-check`): ideas only (CC BY-SA 4.0, not copied).
- Failure modes of AI-built apps: Deng et al., 2026 (arXiv 2606.23130); Supabase, Firebase and Next.js security documentation; Semgrep's 2025 studies of LLM-found IDORs.

## Identifiers used
- OWASP ASVS 5.0.0, written `v5.0.0-<chapter>.<section>.<requirement>` (CC BY-SA 4.0: identifiers only).
- CWE 5.0 identifiers (MITRE). CWE is a trademark of The MITRE Corporation.
- OWASP API Security Top 10 2023 (`API1:2023`), OWASP Top 10 for LLM Applications 2025 (`LLM01:2025`), OWASP Top 10 for Agentic Applications 2026 (`ASI01`): identifiers only.

## Limits to tell users about
- No published precision or recall exists for a read-only reviewer like this one. Authorization checks spread across files or implemented in middleware are where language-model reviewers fail most, so the method makes every guard explicit, and reports "unknown" rather than guessing.
- Results vary between runs. Run the map more than once before relying on the absence of a finding.
