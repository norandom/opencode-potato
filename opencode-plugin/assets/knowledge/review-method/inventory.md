# Inventory and role model (step S3)

Goal: two runs on the same code list the same entry points. Build the list from searches, not from reading: run every search below that applies to a detected stack, once each, over the scope, before you open any handler. Skip tests, fixtures, examples, generated, vendored and build folders. The stack recipes (`stacks/*.md`) add details for their own patterns.

Each search below is one `grep` call from the repository root (where your shell starts: no `cd`), with **one `-e` per alternative** and the vendored folders excluded. Alternatives are separated here by ` · `; never join them with `|` inside a pattern, because the approval check reads every `|` as a pipe and asks the user. For example, the route handler search is:

```sh
grep -rnE --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=.next --include='route.*' -e 'export\s+(async\s+)?function\s+[A-Z]+\b' -e 'export\s+const\s+[A-Z]+\b' src app
```

With many hits, list files (`-l`) or count (`-c`) first, then read the files with `read_file` (`method.md`, "Tools that never ask the user").

## 1. Searches

Each line: what, the alternatives and where to search, then what becomes a row.

HTTP, RPC and other server entry points:
- Next.js route handlers (`--include='route.*'`): `export\s+(async\s+)?function\s+[A-Z]+\b` · `export\s+const\s+[A-Z]+\b`. One row per exported HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS).
- Next.js API pages: every file under `pages/api/` (`find <dir>/pages/api -type f`). One row per method the handler accepts (`req.method` branches), else one row `ANY`.
- Server actions: `^\s*['"]use server['"]`. One row per exported async function of a file-level directive, one per function holding an inline directive.
- Node routers (Express, Koa, Hono, Fastify), registrations with a path literal: `\bapp\.[a-z]+\(\s*.?/` · `[A-Za-z]*[Rr]outer\.[a-z]+\(\s*.?/` · `\bfastify\.[a-z]+\(\s*.?/` · `\.route\(\s*.?/`. One row per method and path; `.use(` lines are mounts.
- Python decorators (FastAPI, Flask): `@\w+\.[a-z_]+\(\s*.?/` · `@\w+\.api_route\(` · `@\w+\.websocket\(`. One row per method and path.
- Django and DRF: `\bre_path\(` · `\bpath\(` (`--include='urls.py'`); `router\.register\(` · `@api_view` · `APIView\b` · `ViewSet\b`. One row per URL and method; viewsets one per action.
- Controllers (NestJS, Spring style): `@Controller\(` · `@Get\(` · `@Post\(` · `@Put\(` · `@Patch\(` · `@Delete\(` · `@All\(` · `Mapping\(`. One row per method handler.
- GraphQL and tRPC: `@Resolver\(` · `@Query\(` · `@Mutation\(` · `@Subscription\(` · `\bQuery\s*:\s*\{` · `\bMutation\s*:\s*\{` · `Procedure\b.*\.query\(` · `Procedure\b.*\.mutation\(`. One `rpc` row per resolver or procedure.
- Edge and serverless functions: `supabase/functions/*/index.*`, `netlify/functions/*`, top-level `api/*` (Vercel), listed with `find` or `ls`. One row per function and method.
- Webhooks (`-i`): `webhook` · `signature` · `constructEvent` · `svix`. The receiving handler is a `webhook` row.
- Jobs: `"crons"` in `vercel.json`; `cron\.schedule` · `node-cron` · `bullmq` · `new Worker\(` · `@shared_task` · `@periodic_task` · `pg_cron`. One row per job; when a scheduler calls an HTTP route, that route is the row.
- Model tools: `tool\(\{` · `tools\s*:` · `tool_choice` · `function_call` · `@tool\b`. One `llm_tool` row per tool.
- Pages with server code (server components, `getServerSideProps`, loaders, form actions): a row only when the page reads non-public data with a privileged client or writes; otherwise count it as "page, render only".
- Client code with security decisions, in client files (`"use client"`, `components/`, `hooks/`): direct database calls `\.from\(` · `\.rpc\(` · `storage\.from\(` join the row of the table, function or bucket they reach; client-side gates `role\s*===` · `isAdmin` · `hasRole` are checked against the route or action behind them.

Database (`-i`, in SQL migrations and schema files):
- Tables and views: `create table` · `create view` · `create materialized view`. Rows: section 3.
- Row level security: `row level security`. Per table: on or off.
- Policies: `create policy` (the `on <table>` and `for <operation>` clauses may sit on the next lines; read them). They feed the role model.
- Storage: `storage\.objects` · `storage\.buckets` · `createBucket`. One row per bucket.
- Functions: `create function` · `create or replace function`. One row per function in an exposed schema, except trigger functions (`returns trigger`).
- Definer functions: `security definer`. Flag the function: it skips row level security.
- Function privileges: `on function` · `alter default privileges`. Who may call each function.
- Table grants: `^\s*grant ` · `^\s*revoke `. Per table and role.

Privileged clients (server code):
- Clients that bypass database policies: `service_role` · `SERVICE_ROLE` · `serviceRole` · `SECRET_KEY` · `createAdminClient` · `supabaseAdmin` · `auth\.admin` · `firebase-admin`. Record the constructor (`path:line`); every handler that imports it is `privileged`.
- Application database connections: `new PrismaClient` · `drizzle\(` · `knex\(` · `new Pool\(` · `createPool` · `sequelize` · `mongoose\.connect` · `create_engine`. The same: their queries carry no row filter of their own.

## 2. Role model

Before rating any authorization cell, write the role model in your working notes, one line per resource. It states what the system itself requires, so each handler can be compared with it:
- **Roles and their order** (for example owner > admin > member > viewer), and where a role is read on the server (`path:line`).
- **Per table or resource and operation** (select, insert, update, delete): the minimum role and the scope predicate of the policy that allows it, with `path:line` of the last migration that defines it (a later `drop policy` or `create or replace` wins). Example line: `invoices: select member (same org); insert/update admin; delete owner (migrations/014.sql:40-58)`.
- **Code-level requirements**: role helpers and the routes that use them for the same resource and operation (`requireRole('admin')` on sibling routes).
- **Functions**: name, `security definer` or not, whether it checks the caller itself (`auth.uid()`, membership, role), fixed `search_path`, and who may execute it. In PostgreSQL every new function is executable by `PUBLIC` unless `revoke ... from public` follows; on Supabase, default privileges in the `public` schema also grant it to `anon` and `authenticated`. A grant to one role revokes nothing from the others. Decide who can call it before judging what it does.
- **Storage**: per bucket, public flag, and the `select` (listing and reading through the API), `insert`, `update`, `delete` policies with their role and path predicate. A public bucket makes object URLs readable; listing still depends on the `select` policy.
- **Privileged clients**: each constructor and the handlers that use it.

The required role for an operation is the strictest of: the database policy for that table and operation, the check sibling routes apply to the same resource and operation, and the role the product shows the action to. Handlers rated in S4 are compared with this line.

## 3. Rows (deterministic)

- One entry point per handler and method for routes, actions, resolvers, webhooks, jobs and model tools, read-only GETs included. Never group or summarise handlers into one row.
- Database objects the browser can reach (exposed schemas): one `client_db_access` or `rpc` row per function callable by `anon` or `authenticated`, one per storage bucket, one per view, one per table without row level security. Tables with row level security on: one row per table whose policies differ from the common pattern; tables whose every policy uses the same scope predicate may share one row: a short trigger (`13 tables via PostgREST, member policy`, under 160 characters) and the table names in the row's `notes`.
- Order and ids: routes and actions first, sorted by path, methods in the order GET, POST, PUT, PATCH, DELETE; then webhooks, jobs, model tools, functions, buckets, tables. Give them to `map_entrypoints_add` in that order: it numbers them `EP-1`, `EP-2`, …, so ids are stable between runs.
- Registration and handler lines come from the search hits (`path:line`), never from memory.
- Every inventoried handler gets its row, clean ones included: never leave rows out to save space or time. `map_report` puts clean rows in `clean_entry_points` (in columns: `schema.md`) and the others in `entry_points`, because the map is what the user reads and what makes two runs comparable.

## 4. Accounting

Every inventoried item ends in exactly one place: a row reviewed from its code, a row marked `confidence: low` with `unknown` cells ("not reviewed: not reached"), or `coverage.not_reviewed` with its reason (out of the requested scope, generated or vendored, over the row limit). Never rate a cell `enforced` or a sink `ok` for a handler whose file nobody read in this run: guards shared by a group count only once you have read each handler's call to them.

`map_report` writes the counts: `coverage.inventory` items (`kind`, `found`, `rowed`, `read`, one per kind) and the first sentence of `coverage.notes`. Add to `coverage.notes` what it cannot know, in a short sentence: items you grouped or left out of the inventory, pages that only render, files read with your own tools.
