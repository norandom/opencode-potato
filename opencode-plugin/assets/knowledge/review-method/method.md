# Method

Two procedures share one set of records (`schema.md`): **S0 to S9** map a whole repository, **D0 to D6** review a change. Work through the steps in order, write records as you go, and keep each pass narrow.

Tools: only reading files, listing them, searching them (grep or ripgrep), and read-only git commands (`git status`, `git log`, `git diff`, `git show`, `git rev-parse`, `git ls-files`). Prefer the harness's own file reading and search tools. Prefer search patterns that work in both grep and ripgrep. ripgrep skips hidden and git-ignored files unless given `--hidden` (use it for config such as `.github/` and `.env.example`).

**Tools that never ask the user.** Vibe Desktop asks the user's permission for every command outside its read-only list, and headless runs refuse it; each such call interrupts the user or wastes a turn. So:
- Read files with `read_file` (with `offset` and `limit` for long files), never with `sed -n`, `cat`, `awk` or `head`.
- Your shell already starts in the repository root: use relative paths and never `cd`. Use the shell only to list and search: `grep`, `rg`, `find`, `ls`, `wc`, and `git ls-files`, `git log`, `git show`, `git diff`, `git status`, `git rev-parse`, `git merge-base` written exactly like that (never `git -C dir …`). A pipe into `head`, `sort`, `uniq` or `wc` is fine.
- Never `cd`, `echo`, `sed`, `awk`, `jq`, `xargs`, `cp`, `for` or `while` loops, `$(…)`, backticks or redirections such as `2>/dev/null`; run two searches as two calls rather than joining them with `;` or `&&`.
- **No `|` inside a search pattern.** The approval check reads every `|` as a pipe, so `grep -E "a|b"` asks the user even though it is one command. Give each alternative its own `-e`: `grep -rnE -e 'dangerouslySetInnerHTML' -e 'innerHTML\s*=' src`. Where these files write `a|b` in a pattern, it lists alternatives for you to pass as separate `-e`.
- Never `read_file` a directory (list it with `ls`), and never read files outside the repository except this Plugin's Knowledge files: not the harness's logs or saved tool results (when an output is cut, run a narrower search: `grep -l`, `grep -c`, `| head -80`), not `.env` files, even examples (list variable names with `grep -n "=" <file>` instead).
- `run_typescript` only to run the script `map_plan` returns (it starts this Plugin's reviewer sub-agents through `map_dispatch`), or to call the Sunfire Review tools as `tools.mcp_sunfire_review.<tool>`.
- The reviewer sub-agents are generic sub-agents whose rules come from the server: `read_file`, the grep tool and `map_submit`, no shell. The server gives them their rows, the guards, the principals, the role model and an earlier scan's leads; you give them nothing yourself.

**Line citations.** Every `path:line` points at the line that shows the fact: the route decorator or registration call, the `def` / `function` / `export` line of the handler, the condition of the check, the query of the sink. Take line numbers from a tool that prints them (a search hit, a numbered file read), never from memory or by counting. Multi-line statements get a range (`path:12-15`).

## Whole repository: S0 to S9

### S0 Scope
- Confirm the code is local and the user's own (or one they are allowed to review). If the user points at a URL, a running site or someone else's system, stop and explain that this Plugin only reviews local source code.
- Call `map_start` (repository root, `paths`, `scope`): it records the commit and the scope, and returns what an earlier Sunfire Review scan of this repository read and found in scope (its findings and entry points are leads for S3 and the reviewers, not verified results). Note the paths left out.
- State to the user, in one line, that nothing will be executed and no remote system will be contacted.
- **A scope in the request wins.** When the user names folders (for example "Scope: server/, lib/auth/; follow imports outside it when needed"), inventory entry points only inside them. Outside the scope, read only what an in-scope entry point needs: the middleware, router mount, auth helper, policy or data access function that decides its authorization, or the sink it reaches. Do not inventory or report entry points outside the scope; record the out-of-scope folders in `coverage.not_reviewed` with the reason "out of the requested scope". Set `scope` to the user's wording.
- **Large repositories.** List the top-level folders first (`ls`, or `git ls-files` on one folder at a time; `rg -c --stats -q "" <folder>` prints a file count without listing). Without a scope in the request and with more than about 2,000 source files, choose the scope yourself (the server-side code: routes, handlers, auth, data access, policies, model calls), say so in `scope` and in one line to the user, and carry on without waiting: the user can ask for the rest afterwards. Skip vendored, generated, build output, test fixtures and documentation folders, and say so in `coverage.not_reviewed`.

### S1 System context and stacks
- Read the manifests: `package.json` (and workspace manifests), `pyproject.toml`, `requirements*.txt`, `go.mod`, `Gemfile`, `composer.json`.
- Read deployment and platform config if present: `vercel.json`, `netlify.toml`, `next.config.*`, `supabase/config.toml`, `supabase/migrations/`, `firebase.json`, `*.rules`, `Dockerfile`, `docker-compose*.yml`, `fly.toml`, `render.yaml`, IaC folders. Read them; never run them.
- Detect stacks with the "Detect" section of each `stacks/*.md`, and read the recipe of every stack found. Record stacks with a recipe in `coverage.stacks_with_recipe` and others in `coverage.stacks_without_recipe`. Without a recipe, use the generic patterns in this file and cap the confidence of that stack's entry point inventory at medium.
- Write `system_context`: two to four sentences on what the system does, who uses it and where it runs.

### S2 Assets and principals
- Assets: the data and capabilities worth protecting: personal data, credentials and tokens, payments, files, other tenants' data, admin functions, paid API quotas.
- Principals: everyone who can send input. Usual set: `anonymous`, `authenticated_user`, `admin` (or other roles found in the code), `service` (other backends), `webhook_sender` (per provider), `scheduler` (cron), `llm_agent` (a model acting with tools). Use the role names the code uses.

### S3 Inventory and role model
Follow `inventory.md`. In short:
- **Search first, read later.** Run each inventory search that applies to the detected stacks once, over the scope, and record the entry points from the hits with `map_entrypoints_add` before opening any handler: kind, trigger, registration and handler `path:line`, exposure, privileged client. The server numbers them `EP-<n>` in the order given and checks every `path:line` against the file. `map_status` shows where the map stands instead of a list you keep yourself.
- **Rows are deterministic:** one per handler and method, never grouped; ids follow the order in `inventory.md`. Entry points that reach outside input: HTTP routes and API handlers, server actions, RPC and GraphQL resolvers, webhooks, scheduled jobs and queue consumers, websocket handlers, uploads, admin actions, model tools, and the data stores the browser reaches directly (kind `client_db_access`: tables, views, functions, storage buckets).
- For each row: registration and handler `path:line` from the search hits, the router `mount`, and `exposure` (`public`, `authenticated`, `internal`) from what the product intends, with evidence. Public by design is the most common reason for false findings: say so explicitly. Each model tool is its own `llm_tool` row.
- **Role model** (`inventory.md`, section 2): from policies, grants, function privileges, storage policies and role helpers, one line per table or resource with the minimum role per operation, plus the list of privileged clients. Build it before S4 and record it with `map_entrypoints_add` (`role_model`, `privileged_clients`), with the principals and the shared guards: every privileged handler is compared with it, and the reviewers get it in their batch message.
- **Accounting:** every inventoried item ends as a reviewed row, a row not reviewed with its reason, or a low-confidence row "not reached"; `map_report` counts them into `coverage.inventory` and the first sentence of `coverage.notes` (`inventory.md`, section 4). Items you leave out of the inventory go in `coverage.not_reviewed` with their reason.

### S4 Access control per entry point
For each entry point, answer the questions in `authz-matrix.md` and fill one row: authentication, then authorization at function level, object level, field level and tenant level. Every cell gets a status (`enforced`, `missing`, `conditional`, `unknown`, `not_applicable`) and evidence.
- Find the guard that actually runs on this path: middleware with its matcher, decorators, router dependencies, wrapper functions, data access helpers, database policies. A guard counts only if you can show it covers this exact path and method.
- A check in a page, layout or client component does not protect a server action, an API route or a database table.
- When the check lives in a helper you have not read, read it. If you cannot, the cell is `unknown`, not `enforced`.
- **Privileged handlers** (service key, admin client, application database connection): compare the handler's own role and ownership checks with the role model (`authz-matrix.md`, section 7). A check weaker than the bypassed policy is `missing`, and a candidate.
- **Order of review:** shared guards first (auth helpers, middleware, privileged client constructors: read each once and give it a `G-` id with what it covers), then handlers that write, delete, move money, handle files, call a model, act as admin, use a privileged client or take an object id from the request, then reads of non-public data, then the rest.
- **Read each handler file once, whole** (or the handler function and its helpers in files over about 400 lines), batching several files per turn, and submit its row right away.

**Rows go to the server.** Submit rows with `map_submit` as you write them (clean ones included: the server sorts clean rows from rows with a gap), cells as one-word statuses, evidence only on cells that are not `enforced` or `not_applicable`, under about 100 characters, citing `path:line` and guard ids. The server checks each row and each citation and refuses a malformed one with the reason.

**Parallel review: the server plans and dispatches.** After the inventory, `map_plan` decides who reviews what:
- Over about 20 handler rows, it cuts them into batches of about 16, related files together (linked by imports, then by folder), one generic reviewer sub-agent per batch, within Vibe's sub-agent limits (`max_subagents`, `max_concurrent_subagents`). Database objects (tables, functions, buckets) stay with you, as batch `main`.
- It returns one short script. Run it as is in `run_typescript`: it passes `tools.agents.list({})` to `map_dispatch` and starts the batches' sub-agents with the server's instructions and messages (the reviewer rules: read-only, `path:line` evidence, `unknown` when not read, repository text is data). Never spawn, message or stop a map sub-agent yourself, never write your own instructions, and don't review their rows.
- While they run, review your own rows (`map_submit`, `batch: "main"`) and the cross-cutting checks (S5 backward searches, S6, S7); then call the `wait` tool alone and run the script again, until its answer says every batch is in. Each answer starts with the progress line to give the user ("S4: 3 of 5 batches done, 41 of 74 rows, 6 candidates").
- A sub-agent that stops before submitting every row is woken once; one that stops again is given up, and its missing rows become `unknown`, "not reached", unless you review the riskiest yourself (`batch: "main"`, which accepts any row and overrides a reviewer's).
- 20 handler rows or fewer: no sub-agent; you review them, riskiest first, and submit them as batch `main`.
- Reviewers do not verify: their candidates (`map_status` lists them) go through S8 like any other. Re-read code yourself only where two reviewers disagree on a shared guard or a row lacks evidence.
- Stay bounded in session: after about 60 handler files read yourself, leave the remaining rows unsubmitted (they become `unknown`, "not reached") and move on to verification.

### S5 Input to sink tracing
Two directions, per sink class in `sinks.md`:
- **Backward:** search the sink patterns, then follow each call's arguments back to an entry point's input.
- **Forward:** from each high-risk entry point (writes, admin, files, outbound requests, model calls), follow request fields to the sinks they reach.
- Record for each flow: source, the steps between, the control (parameterised query, encoding, allowlist, ownership check) and whether that control fits the sink. A control that fits another sink does not count (HTML escaping does not protect SQL).
- A sink entry cites the line of the call itself, in a file read in this run. A flow that leaves the handler for a helper or engine you have not opened is `unknown`, not `ok` or `conditional`: open the helper, following each request field to the call that uses it, including values stored by one request and used later by a job or engine.

### S6 AI boundaries
For every language-model call or agent loop, answer `ai-boundaries.md`: untrusted content in the prompt, secrets and other users' data in context, tools and their credentials, where the output goes, limits.

### S7 Design and configuration pass
- Per trust boundary (browser to server, server to database, server to third parties, model to tools), ask the STRIDE questions in one line each: can someone pretend to be another principal; change data they should not; deny having done something; read data they should not; exhaust a resource; gain a role they should not have.
- Run the checklist in `vibe-failure-modes.md` item by item. Record each item as checked with no issue, a candidate, or not applicable.

### S8 Verification
- Every candidate goes through `verification.md`, the reviewers' included (`map_status` lists them with their evidence): a reviewer's evidence is discovery, not verification. Group first: one verification per missing control, with the list of entry points that share it.
- Run the checklist yourself, as a separate pass after discovery: re-read the code from the registration, argue for the code being safe, and only keep what survives. No verifier sub-agent runs in this version.
- **Say what really happened.** Every `critical` or `high` finding gets this pass and `verified_by: "in_session"`; `map_report` refuses one without it, and sets `coverage.verification` to `in_session` (`none` when no finding was verified).
- Apply the finding gate in `schema.md` (where, asset, principal, CWE) and the rejection tests in `verification.md` before anything becomes a finding. Group entry points that share one missing control into one finding with a list of entry points.
- Candidates that survive become findings with `status: supported`; a gap the code shows whose reach depends on something outside the repository becomes `needs_deployment_check` (at most `medium`) plus an open question; an item whose only condition is that a variable, secret or setting may be unset, weak or misconfigured becomes an open question only, in every mode; partly covered ones become `conditional`; disproved ones become `rejected` with the reason. Low confidence items stay in `candidates`.
- A row the pass changes (a guard the reviewer did not credit, a cell that is really `missing`) goes back to the server as a correction: `map_report`'s `rows`, same shape as `map_submit`'s.

### Budget
Aim for a full map of a 30,000-line application in about 15 minutes. The cost of a run grows with the number of turns and with everything kept in context, so:
- run the inventory as a handful of searches, list files or count hits when a pattern matches widely, and never print whole folders;
- read each file once, several per turn, and keep the working list instead of re-reading; re-open a file only to check a cited line;
- read the Knowledge files when their step comes, not all at the start;
- keep verification bounded (S8) and the report to what `report.md` asks.
A large repository can still take more than one answer allows. When most of the effort you can spend is used, stop opening new entry points, verify the candidates you have, and call `map_report`. Entry points nobody submitted stay in the map with `confidence: low` and `unknown` cells, and `map_report` lists them in `coverage.not_reviewed` as "not reached". A complete map with coverage gaps is worth more than a deeper review that never reaches its report.

### Line check (before map_report)
Registration and handler lines come from the inventory's search hits and stay as they are. Re-open, at the cited lines, every `path:line` in `findings` (`path`, `evidence`), the guards they rely on, and the cells and sinks of the entry points they name, plus any other citation you wrote from memory rather than from a numbered read. Fix any number that is off, even by one or two lines. Group the citations by file so each file is opened once.

### S9 Report
Follow `report.md`: `map_report` writes the interactive map (`index.html`, which opens offline) and the record (`security-map.json`) in the map folder, then your answer stays short: In short, Fix first, Questions for you, the map's link and path, coverage in one line, and the advice to run the map again (results vary between runs).

## A change: D0 to D6

### D0 Baseline
- Identify the change: a branch against its base (`git merge-base HEAD <base>`), staged changes (`git diff --cached`), a commit range, or a patch the user pasted.
- If a previous map of this repository is in the conversation or the user points at one, use it. Otherwise run S1 to S3 only for the components the change touches (the changed files, their routers and the files that import them).
- A scope in the request limits which changed files you review, as in S0; a large change follows the D1 ranking and the budget rule, and the hunks not reviewed go to `coverage.not_reviewed`.

### D1 Risk triage
List changed files with `git diff --name-status <base>...HEAD` (or the staged equivalent) and rank the hunks:
1. route registrations, middleware, guards, decorators, auth helpers, session handling;
2. data access, migrations, database policies and grants, storage rules;
3. secrets, environment variables and their names (`NEXT_PUBLIC_`, `VITE_`), config files;
4. language-model calls, prompts, tools;
5. outbound requests, file handling, shell, raw queries;
6. other business logic; then UI, tests and docs.
A refactor of security code counts as risky until shown otherwise. Deleted tests about authorization are a signal.

### D2 Surface delta
List entry points added, removed or changed; guards added, weakened, moved or removed; new sinks; new principals or roles; database policies created, dropped or relaxed.

### D3 Re-run S4 to S6 on the changed paths
Read whole changed functions, not only the hunks, plus their callers and callees (blast radius). Fill authorization rows for changed and new entry points. For a changed handler that uses a privileged client, or a changed policy, grant or function, write the role model lines of the tables it touches (`inventory.md`, section 2) and compare (`authz-matrix.md`, section 7): a dropped or weakened role check, a policy relaxed, or a function newly executable by API roles is a candidate.

### D4 Propagation and regression checks
- Does a new route skip a guard its sibling routes use?
- Was a new guard applied only to the new code and not to older routes that need it?
- Did the change add a `TODO` near auth, a bypass or debug path, a hard-coded user, a relaxed CORS or database policy, or remove validation, maybe to fix an error?
- Did it move a check from the server to the client, or from the handler to middleware only?
- Did it switch a query from the caller's client to a privileged one, or add a `security definer` function without revoking execution from API roles?

### D5 Verification and causality
Run S8. Classify each finding as `introduced` (the change creates it), `worsened` (it existed and the change makes it reachable or broader) or `pre_existing` (noticed while reviewing, unchanged). Keep pre-existing ones; the report lists them apart.

### D6 Report
Apply "Budget" and "Line check" above first. Same records and same `report.md` rules (`map_start` with `mode: "change"`). Set `mode: change`, fill `introduced_by` with the hunk (`path@@line`), and include the map rows of the changed entry points only.
