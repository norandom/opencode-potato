# Report (steps S9 and D6)

The result is an interactive HTML map plus a short answer in the conversation. `map_report` writes the map; you never write report files yourself, and nothing goes into the user's repository outside `.potato-map/`.

## Who reads it

Many users are not security experts: they built an app, often with an AI, and want to know what it exposes and what to fix. Write for them first; the map holds the precise details for developers.
- Plain words. Say "anyone on the internet", "a signed-in user", "another user's notes". Explain a technical term once, in a few words, the first time it appears: "row level security (database rules that limit each user to their own rows)".
- Impact as a consequence, never as a method: "any signed-in user could edit another user's notes". Never say how someone would do it.
- Short cells and sentences. One idea per bullet.
- Do not describe your own process or the tools: the user only needs the result.

## Two reader fields in the record

Give them to `map_report` (always):
- `summary` (top level): two or three short, plain sentences, under 60 words: what the app is, what it exposes (counts by who can reach it), and what to fix first.
- `impact` (each finding): who could do what if the finding holds, in one plain sentence, under 300 characters. For a rejected finding, say why there is no impact.

## Writing the map: map_report

Call `map_report` once, after verification (S8) and the line check, with the parts only you know:
- `summary`, `system_context`, `assets`;
- `findings` in the shape of `schema.md` (`impact` included, `verified_by: "in_session"` on every critical or high one);
- `candidates` (low confidence, never findings), `open_questions`;
- `rows`: corrections to the reviewers' rows after verification, same shape as `map_submit`'s;
- `coverage`: `stacks_with_recipe`, `stacks_without_recipe`, `not_reviewed` (paths or groups you left out, with the reason), `notes` (anything else worth knowing; the inventory sentence and the advice to run the map again are added for you).

The server adds the rest from the map folder: the principals, guards and every entry point's row (clean rows in columns; rows nobody submitted as `unknown`, "not reached"), `coverage.inventory`, `files_read` and `verification`. It checks the findings (the finding gate, `verified_by`, every evidence `path:line` against the file) and refuses with the list of what to fix: fix those and call it again. Then it writes, in `<repo>/.potato-map/<id>/` and nowhere else:
- `index.html`: the interactive map (Overview, Map, Findings, Coverage). It opens offline in any browser, and the link `map_report` returns serves it on 127.0.0.1 while the Vibe session is open;
- `security-map-data.js`: the document the page loads;
- `security-map.json`: the machine-readable record, for tools and for comparing runs.

## The answer: short

After `map_report`, answer in a few lines, with these headings, and nothing else:

### 1. Title and one line
`# Security map: <repository>` (a change review: `# Security review of <branch or range>`), then one line: the commit, the scope in a few words, and "Read-only: nothing was run, installed or contacted."

### 2. In short
Exactly three bullets, **one sentence each, at most 30 words each**, filled in from this template and nothing else (no extra sentences, no lists in parentheses, no dashes, nothing after the last count of the first bullet):

```text
- **What it exposes:** <N> entry points: <a> for anyone, <b> for signed-in users or API keys, <c> for other services.
- **Fix first:** <n> findings (<counts by severity>); first <F-id>: <who could do what, in under 15 words>.
- **Only you can tell:** <q> questions about <two or three topics>.
```

`map_report`'s answer gives the counts. With no finding, the second bullet is: "**Fix first:** no problem found in this run, which is not proof there is none (see Coverage)." A change review adds one bullet first, also one sentence under 30 words: **What the change does to security:** entry points or checks added, removed or weakened.

### 3. Fix first
Active findings (not rejected), most severe first, at most five rows; then "N more in the map" if there are more.

| ID | Risk | What is wrong | Who could do what | Fix |
| --- | --- | --- | --- | --- |
| F-03 | 🔴 High | Photo delete does not check the photo's album | Any signed-in user could delete another user's photos | Delete by photo id and album id, after the album check |

- Risk: 🔴 Critical, 🔴 High, 🟠 Medium, 🟡 Low, ⚪ Info.
- Each cell under about 15 words. "Who could do what" is the finding's `impact`.
- A change review titles it "Fix before merging" and lists only findings the change `introduced` or `worsened`.

### 4. Questions for you
The open questions, numbered, one sentence each, saying where to look ("in your Supabase dashboard", "in your hosting settings") and what the answer changes.

### 5. The map
The link `map_report` returned, as a Markdown link ("works while this session is open"), and the full absolute path of the saved `index.html` ("opens offline in any browser"). It holds file paths and code snippets from their repository: keep it out of shared folders.

### 6. Coverage
One line: entry points reviewed out of found, not reached or not reviewed, verification in session, and "One run: results vary, and a clean result is not proof of absence."

No Mermaid diagram, no Details blocks, no table of every entry point and no YAML record: the map and `security-map.json` hold them. Print the answer once, in your final message.

## Files elsewhere, only on request
If the user asks for the record or the map somewhere else, copy the files from the map folder where they say (never retype them) and mention that they hold code snippets and file paths, so they may not want to commit them.
