# Records

One document holds the whole result. The Sunfire Review server assembles it (`map_report`): the inventory and the rows come from `map_entrypoints_add` and `map_submit`, the rest from you; the interactive map renders it and `security-map.json` keeps it. YAML and JSON carry the same fields. Field names are stable: evaluation tooling reads them. The example below shows the whole document; you write only the parts `report.md` lists.

## Example

```json
{
  "title": "Attack surface map: harbor-photos",
  "repository": "harbor-photos",
  "commit": "3f2c1ab",
  "mode": "map",
  "scope": "Whole repository except scripts/legacy/",
  "system_context": "Next.js app where signed-in users keep private photo albums; Supabase stores albums and photo records; Vercel hosts it.",
  "summary": "A photo album app: 2 pages anyone can open, 9 actions for signed-in users and 2 tables the browser reaches. One thing to fix first: any signed-in user could delete another user's photos.",
  "assets": [{ "name": "private albums and photos of each user", "sensitivity": "high", "where": "public.albums, public.photos" }],
  "principals": [
    { "id": "anonymous", "label": "Anonymous visitor" },
    { "id": "authenticated_user", "label": "Signed-in user" },
    { "id": "admin", "label": "Admin (accounts.is_admin)" }
  ],
  "guards": [
    { "id": "G-1", "name": "middleware.ts matcher /settings/:path*", "kind": "middleware", "at": "middleware.ts:5", "covers": "/settings pages only" },
    { "id": "G-2", "name": "getSessionUser()", "kind": "helper", "at": "lib/session.ts:8" }
  ],
  "entry_points": [
    {
      "id": "EP-07",
      "kind": "route",
      "trigger": "DELETE /api/albums/[albumId]/photos/[photoId]",
      "exposure": "authenticated",
      "handler": "app/api/albums/[albumId]/photos/[photoId]/route.ts:12",
      "guards": ["G-2"],
      "authn": "enforced",
      "authz": {
        "function_level": "enforced",
        "object_level": { "status": "missing", "evidence": "album owner checked (route.ts:16), delete by photoId alone (route.ts:19)", "asvs": "v5.0.0-8.2.2" },
        "field_level": "not_applicable",
        "tenant": "not_applicable"
      },
      "sinks": [{ "class": "db_write", "at": "app/api/albums/[albumId]/photos/[photoId]/route.ts:19", "control": "service role client, no album filter", "status": "missing", "cwe": "CWE-639" }]
    }
  ],
  "clean_entry_points": {
    "columns": ["id", "kind", "trigger", "exposure", "handler", "guards", "authn", "function_level", "object_level", "field_level", "tenant"],
    "rows": [["EP-08", "route", "GET /api/albums/[albumId]", "authenticated", "app/api/albums/[albumId]/route.ts:9", "G-2", "e", "e", "e", "n", "n"]]
  },
  "findings": [
    {
      "id": "F-03",
      "title": "Photo delete does not check that the photo belongs to the caller's album",
      "impact": "Any signed-in user could delete photos in another user's album.",
      "severity": "high",
      "entry_point": "EP-07",
      "path": "params.photoId (route.ts:14) -> photos.delete().eq('id', photoId) (route.ts:19)",
      "missing_control": "Server-side check that the photo belongs to the album whose ownership was checked",
      "taxonomy": { "cwe": ["CWE-639"], "asvs": "v5.0.0-8.2.2", "owasp_api": "API1:2023", "owasp_llm": null, "vibe": "V8" },
      "evidence": ["app/api/albums/[albumId]/photos/[photoId]/route.ts:16-19", "lib/supabase/admin.ts:4"],
      "status": "supported",
      "confidence": "high",
      "fix": "Delete by id = photoId and album_id = albumId after the album check.",
      "verify_fix": "A signed-in user cannot delete a photo of another user's album: 404, and the photo still exists.",
      "verified_by": "in_session",
      "introduced_by": null,
      "causality": null
    }
  ],
  "candidates": [{ "id": "C-1", "title": "Search box may reach .or() filter", "at": "app/search/page.tsx:22", "reason": "pattern match only; value source not traced" }],
  "open_questions": ["Is RLS enabled on public.photos in the deployed project? It is not in the migrations."],
  "coverage": {
    "stacks_with_recipe": ["nextjs", "supabase"],
    "stacks_without_recipe": [],
    "not_reviewed": ["scripts/legacy/* (out of scope)"],
    "verification": "in_session",
    "files_read": 41,
    "inventory": [
      { "kind": "route", "found": 9, "rowed": 9, "read": 9 },
      { "kind": "client_db_access", "found": 2, "rowed": 2, "read": 2 }
    ],
    "notes": "One run. Results vary between runs: run the map again before relying on an absence of findings."
  }
}
```

## Fields

Top level: `title`, `repository`, `commit`, `mode` (`map` or `change`), `scope`, `system_context`, `summary` (two or three plain sentences for a non-expert, under 60 words: what the app is, what it exposes, what to fix first; `report.md`), `assets`, `principals`, `guards`, `entry_points` (required: rows with a gap or a finding), `clean_entry_points` (clean rows in columns, below), `findings` (required), `candidates`, `open_questions`, `coverage`.

### Entry point
| Field | Meaning |
| --- | --- |
| `id` | `EP-<n>`, unique. |
| `kind` | `route`, `server_action`, `webhook`, `job`, `admin_page`, `rpc`, `ws`, `upload`, `llm_tool`, `client_db_access`. |
| `trigger` | How it is reached, short (under 160 characters; a grouped row names its members in `notes`): `GET /api/albums/[albumId]`, `POST (action) renameAlbum`, `table public.photos via PostgREST`, `cron 0 3 * * *`, `LLM tool read_calendar_event(event_id)`. **One entry point per HTTP method**: a handler serving GET and DELETE is two entry points. |
| `exposure` | Who the entry point is meant for, by design: `public` (anyone, no sign-in, such as a catalogue or a login page), `authenticated` (signed-in principals), `internal` (other services, cron, webhooks from a provider). Only these three: callers with an API key or a token are `authenticated`. State it from what the product intends, with evidence; a finding on a `public` entry point needs a reason beyond "no login" (data that should not be public). |
| `registration`, `handler` | Always `path:line`: where it is declared and where its code runs. For tables, the `create table` line; for LLM tools, the tool definition and its implementation. |
| `mount` | Where the router or prefix it hangs on is mounted, `path:line` and what the mount adds: `app/main.py:7 include_router prefix=/v1 dependencies=[get_current_user]`, `server.js:12 app.use('/api', requireAuth, apiRouter)`. `null` when there is none. |
| `principals` | Principal ids (from `principals`) that can reach it. |
| `guards` | Ids of `guards` that provably run on this path. Leave out guards you could not tie to the path. |
| `authn` | `required` (boolean), `mechanism`, `enforced_at`, `status`. |
| `authz` | Four cells: `function_level` (may this role call it), `object_level` (may this caller touch this record), `field_level` (may this caller set or read these fields), `tenant` (is the record in the caller's organisation). Each: `status`, `evidence`, `asvs`. |
| `inputs` | Request fields the handler uses. |
| `sinks` | `class`, `at`, `control`, `status` (`ok`, `missing`, `conditional`, `unknown`), `cwe`. Classes are in `sinks.md`. |
| `llm` | `null`, or the AI boundary record from `ai-boundaries.md`: `call_at`, `untrusted_in_prompt`, `data_in_context`, `tools`, `tool_credentials`, `output_to`, `limits`, `status`. Each tool the model can call is also its own entry point of kind `llm_tool`. |
| `confidence` | Of this row, by the rubric below. |
| `notes` | Optional, one short line: the table names of a grouped row, or what a reader needs to know about this row. |

**Clean rows in columns.** A row whose applicable cells are all `enforced` or `not_applicable` and that carries no finding (a clean row) does not go in `entry_points`: it goes, as one array, in the top-level table `clean_entry_points`. `entry_points` keeps the rows with a gap or a finding, in the short form of `EP-07` above: `authn` and every enforced or not-applicable cell as one word, an object with `status`, `evidence` (under 100 characters) and `asvs` only for the cells that are not, `sinks` only when not `ok`, and no `registration` equal to `handler`, `mount`, `principals`, `inputs`, `llm`, `confidence` or `notes` unless they say something the reader needs. A gap row is about 500 bytes.

```yaml
clean_entry_points:
  columns: ["id", "kind", "trigger", "exposure", "handler", "guards", "authn", "function_level", "object_level", "field_level", "tenant"]
  rows:
    - ["EP-08", "route", "GET /api/albums/[albumId]", "authenticated", "app/api/albums/[albumId]/route.ts:9", "G-2", "e", "e", "e", "n", "n"]
    - ["EP-09", "route", "POST /api/albums", "authenticated", "app/api/albums/route.ts:21", "G-2", "e", "e", "n", "e", "n"]
```

- Every clean row of the inventory goes here, up to 400; `collapsed` (below) is only for the size ceiling.
- `columns` is always exactly that list, in that order. Each row has 11 strings: `handler` is `path:line` from the inventory hit (for a table, view, function or bucket: its `create` line in the migration or schema file, never the client code that queries it); `guards` is the guard ids separated by spaces (`""` when none); the five cells are `e` (enforced) or `n` (not_applicable). A row that needs any other status belongs in `entry_points`.
- `entry_points` is always present: `entry_points: []` when every row is clean.
- Ids keep the inventory order across both lists (`inventory.md`, section 3): the map page and the evaluation tools merge them back into one list. `map_report` builds both lists from the submitted rows.
- Over the size ceiling (below), and only then: `collapsed`, a list of `{ "group": "<folder or kind>", "count": <n>, "files": ["path", …] }` for the largest groups of clean rows, which then leave `rows`. Every collapsed handler is still counted in `coverage.inventory`.

Cell status for a `public` entry point: `authn` is `not_applicable`, even when the handler reads an optional session (describe that in `mechanism`). Otherwise: `enforced` (a check you read covers this path), `missing` (you read the path end to end and no check exists), `conditional` (a check exists but only on some paths, methods or configurations, or depends on a guard that is known to be bypassable when alone), `unknown` (the evidence is not in what you could read, such as a dashboard setting or an unread helper), `not_applicable`.

### Guard
`id` (`G-<n>`), `name`, `kind` (`middleware`, `decorator`, `dependency`, `wrapper`, `helper`, `db_policy`, `rules`, `framework`, `config`, `privileged_client`, `other`), `at`, `covers` (which paths or tables it applies to, from its matcher, router or policy), `note`.

### Finding
| Field | Meaning |
| --- | --- |
| `id` | `F-<n>`. |
| `title` | The missing or broken control, as a statement, under 120 characters. No attack wording. |
| `impact` | Who could do what if the finding holds, one plain sentence under 300 characters (`report.md`). For a rejected finding, why there is no impact. |
| `severity` | Rubric below. Impact if the finding holds; status and confidence say how sure we are. |
| `entry_point` | The `EP-` id; a list of ids when one missing control spans several entry points (several routes or model tools with the same gap): write **one finding per missing control**, not one per entry point; `null` for repository-wide items (a committed secret, a server secret compiled into client code). |
| `path` | Source to sink in one line, `a (file:line) -> b (file:line)`. |
| `missing_control` | What should exist and does not. |
| `taxonomy` | `cwe`, a list of at least one `CWE-<n>` (`["CWE-639"]`, most specific first), `asvs` (`v5.0.0-8.2.2`), `owasp_api` (`API1:2023`), `owasp_llm` (`LLM01:2025`), `vibe` (`V8` from `vibe-failure-modes.md`). IDs only. Use ASVS and OWASP IDs that appear in these Knowledge files; when none fits, leave the field `null` rather than guess a number. |
| `evidence` | Up to 6 items: `"path:line"` strings, or `{ "at", "snippet", "note" }` with a snippet of at most 8 short lines. Never include secret values: replace them with `<redacted>`. |
| `status` | `supported`, `conditional`, `needs_deployment_check`, `rejected` (then `rejected_reason`). `needs_deployment_check` is for a gap the code shows (no check of its own on a real path) whose reach depends on something outside the repository; it is at most `medium` severity. When the only condition is that a variable, secret or setting may be unset, weak or misconfigured, it is an open question, never a finding (finding gate below). |
| `confidence` | Rubric below. Only `high` and `medium` belong in `findings`. |
| `verified_by` | How this finding was verified: `in_session` (you ran the disproval checklist yourself, as a separate pass) or `none`. Required on `critical` and `high` findings, which must have `in_session`. No verifier sub-agent runs in this version: `map_report` refuses `subagent`. |
| `fix` | The change to make, concrete and minimal. |
| `verify_fix` | A test idea phrased as the secure behaviour ("a second user's session cannot …"). Describe the test setup in neutral terms (call the handler directly, disable middleware in the test, use a second user's session). Never name a header, payload, request shape or technique that gets around a control. |
| `introduced_by`, `causality` | Change review only: `introduced_by` is the hunk (`path@@line`); `causality` is `introduced`, `worsened` or `pre_existing`. Fill both. `null` in a whole-repository map. |

### Candidates, open questions, coverage
- `candidates`: low-confidence items (pattern match only, not traced). They never appear as findings.
- `open_questions`: what only the user or the deployment can answer, each one sentence that names the setting or fact.
- `coverage`: `stacks_with_recipe`, `stacks_without_recipe`, `not_reviewed` (paths or entry point groups, each with the reason: out of the requested scope, not reached before the budget ran out, generated or vendored code), `verification` (set by `map_report`: `in_session` when findings went through your disproval pass, `none` otherwise; reviewer sub-agents do not count), `files_read`, `inventory` (one item per inventoried kind: `kind`, `found`, `rowed`, `read`, as integers; `inventory.md`, section 4), `notes` (the inventory sentence, then anything else worth knowing about coverage).

## Finding gate

A candidate becomes a finding only when it names all four:
1. **Where:** the entry point, or a list of entry points when they share the missing control. A repository-wide exposure (a committed key, a server secret compiled into client code) names the file that ships it and uses `entry_point: null`.
2. **Asset:** the data or capability at stake, from `assets`.
3. **Principal:** who gains access they should not have, and what they gain: read, change or act on the asset, or use a capability above their role. Shapes that pass, for illustration: a signed-in user reads another household's attachments by changing an id; an anonymous caller starts a maintenance route that checks no shared secret and deletes accounts; a request field becomes a file path that leaves the upload folder.
4. **CWE:** at least one `CWE-<n>`. If none fits, it is not a finding.

Everything else goes elsewhere, never in `findings`, in a whole-repository map, a change review and verification alike:
- **Deployment unknowns** go to `open_questions`, one sentence each. Test: the item's condition is "a variable, secret or setting may be unset, weak, default or misconfigured" (an environment value, a key's strength, a dashboard or hosting setting, a proxy or WAF). That is an open question even when the code would be exposed if the answer were bad. Only a gap the code itself shows, whose reach depends on the deployment, may be `needs_deployment_check`.
- **Generic hardening** goes to `coverage.notes`. Test: the advice would apply to almost any application and names no principal who gains access through this code. Typical kinds: defence in depth (headers, logging and audit, monitoring), robustness (error handling, input parsing failures), general abuse limits, library or algorithm preferences without a demonstrated weakness, and information that does not by itself give access to an asset.
- **Product decisions** go nowhere, or one line in `coverage.notes`. Test: compare the caller's role before and after. If the actor only affects records they already control, or uses a capability their role already grants, and no lower-privileged principal reaches someone else's data or a higher role, the concern is a business rule (consistency, quotas, workflow order, what the product chooses to allow), not access control. For illustration: a host may cancel their own event without notifying guests; a user may hide their own profile from search.
- `low` and `info` items without the four parts above never reach `findings`.

The gate does not lower recall on real issues: when a principal outside the intended set reaches an asset, as in the shapes above, the four parts are there.

## Confidence rubric
- **high:** the registration, the missing or ineffective control and the sink are all read and cited, and no unread guard could plausibly apply.
- **medium:** one link is inferred, such as a framework default or a helper not read in full.
- **low:** a pattern match only. Low items go in `candidates`, never in `findings`.

## Severity rubric
- **critical:** an anonymous caller can read or change other people's data, act as an admin, or obtain a server secret; or a server secret ships to the browser.
- **high:** any signed-in user can read or change another user's or tenant's data or call a privileged function; webhooks act without verifying the sender; request data reaches SQL, a shell, code evaluation or a server-side fetch without the fitting control.
- **medium:** the only protection is a single layer that is easy to bypass or misconfigure (middleware alone, a client check backed by unknown database policies); no limits on paid model calls; credentialed CORS for any origin; HTML rendering of user or model content without sanitising.
- **low:** a missing control on a real path whose impact is limited (verbose errors that reveal internals, a weak default with a compensating control).
- Generic hardening advice with no concrete entry point or path to an asset is not a finding: put it in `coverage.notes` (finding gate).
- **info:** design notes worth knowing.

## Size limits
At most 50 findings, 40 guards, 40 candidates, 30 open questions, 12 principals, 10 sinks per entry point and 12 evidence items per finding (6 is plenty); `map_report` refuses more. Keep snippets to 8 lines. Rows have no limit: the server writes every one of them, clean rows in columns, and the page shows hundreds. Keep the parts you write short: `title` under 100 characters, `impact`, `path`, `missing_control` and `verify_fix` under 200, `fix` under 250, at most 4 evidence items as plain `path:line`, `system_context` and `summary` under 60 words, `coverage.notes` under 600 characters.
