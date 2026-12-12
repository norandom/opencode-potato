---
name: severity-scale
description: Potato's severity scale (critical, high, medium, low) used to rate security findings, and what each finding field means.
---

# Severity scale

Potato Review rates each finding with Potato's scale, from what the code
read proves. Findings come from reading the code, not from running it: each
is a hypothesis to confirm.

| Severity | Definition | Key test |
|---|---|---|
| critical | Immediate, confirmed risk, no preconditions. Catastrophic for a customer, multiple services, or the organization. | No preconditions + catastrophic + confirmed |
| high | Confirmed issue with a clear, provable exploitation path across instances or customers. Limited preconditions or internal knowledge. | Clear path + multi-tenant + limited preconditions |
| medium | Confirmed, bounded impact: one customer context, or scoped denial of service. | Confirmed + bounded |
| low | Confirmed weakness with limited impact: the code shows how it is exploited, but only under several conditions or for little gain. | Confirmed + limited |

The table is Potato's rubric (`settings/severity_settings.py`), except the
low row: Potato's reads "anti-pattern with no confirmed impact", because a
later Potato stage confirms findings. Potato Review has no such stage, so
a weakness without a confirmed exploitation path is not reported at all.
How the sub-agents apply it:

- critical needs all three: no precondition, a catastrophic impact (code or
  command execution, reading or changing any data, bypassing
  authentication), and the whole path confirmed in the code read.
- high: a confirmed path with limited preconditions, such as a logged-in
  user. Anything behind a login is high at most.
- medium: a confirmed, bounded impact, or a path that rests on something the
  repository doesn't show.
- low: a confirmed weakness whose exploitation needs several conditions or
  gains little.
- No finding: safe code that could be written differently, a flow a check
  stops, an operator's own command-line arguments or environment.
- Weak password hashing is medium at most.
- Hard-coded secrets, debug flags, verbose errors and missing hardening
  settings are low, or medium at most when the code shows them used for
  something security-relevant. They are high or critical only when the code
  proves a concrete exploitation path.
- Between two levels, the lower one, with the reason.

# Finding fields

| Field | Meaning |
|---|---|
| source | Where the untrusted input comes from, as written in the code. For an anti-pattern, the value or setting. |
| sink | The dangerous operation it reaches, as written in the code. |
| line | Line of the sink in the reviewed file. |
| cwe_id, cwe | The closest CWE entry. |
| vulnerability | The known class, such as SQL injection; empty for an anti-pattern. |
| reasoning | How the input reaches the sink, and which check is missing. |
| impact | What an attacker can do. |
| in_change | Changes reviews: whether the sink is in the lines the change added or modified. Findings outside them are in pre-existing code the change touches. Always false in a repository scan. |
| also_reported_at | Other places where the same flow was reported (the caller of the function whose sink is reported, or where a setting is used), merged into this finding. It keeps the highest severity of the group. |

# Report files

Each run lives in `<repo>/.potato-review/<id>/` (git ignores `.potato-review/`):
`run.json` (scope and files), `units/` (each file's findings),
`findings.json`, `report.md` and `report.sarif`. A repository scan adds
`entrypoints/store.json` (the discovery sub-agent's store) and
`entrypoints.json` (the entry points: type, method, route, file, handler,
inputs, description, reaches).
