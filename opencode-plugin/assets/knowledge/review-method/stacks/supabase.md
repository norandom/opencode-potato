# Stack recipe: Supabase

## 1. Detect
- `@supabase/supabase-js`, `@supabase/ssr` or `@supabase/auth-helpers-*` in `package.json`; `supabase` in Python requirements; a `supabase/` folder with `config.toml`, `migrations/` or `functions/`.

## 2. Entry points
- **Direct database access (`client_db_access`).** With the publishable (`anon`) key, the browser can call every table, view and RPC function in the exposed schemas (by default `public`), limited only by grants and row level security. Record one entry point per table, view or function that is exposed and holds non-public data:
  - tables and views: `rg -n -i 'create (table|view|materialized view)( if not exists)?\s+' supabase/migrations`
  - functions callable as RPC: `rg -n -i 'create (or replace )?function\s+' supabase/migrations`, then `security definer` and `(grant|revoke) [a-z, ]*on function|alter default privileges` to know which skip RLS and who may execute them
  - tables used from code: `rg -n "\.from\(['\"][a-zA-Z_]+['\"]\)"`
  - exposed schemas: `[api] schemas` in `supabase/config.toml`
- **Edge Functions (`route`).** `supabase/functions/<name>/index.ts` (`Deno.serve`). `verify_jwt = false` under `[functions.<name>]` in `config.toml` means no JWT check at the gateway.
- **Storage (`upload`).** `rg -n "storage\.from\(|createSignedUploadUrl|createSignedUrl"`; bucket policies live on `storage.objects` (one row per bucket, rated per operation: `select` covers listing through the API, even for a public bucket).
- **Database webhooks and triggers** calling HTTP (`pg_net`, `supabase_functions.http_request`).

## 3. Auth primitives and gaps
- Clients: `createBrowserClient` / `createClient` with the publishable key (runs as `anon` or the signed-in user); `createServerClient` (user's session from cookies); a client built with the secret or `service_role` key **bypasses RLS** and must stay on the server and be used only after the code has done its own authorization.
- Identity on the server: `auth.getUser()` (checks with the auth server) or `auth.getClaims()` (verifies the JWT). `auth.getSession()` on the server reads the cookie without verifying it: do not authorize with it alone.
- RLS: per table, `alter table ... enable row level security`, then `create policy ... for select|insert|update|delete to <role> using (...) with check (...)`.
  - RLS on with no policy for an operation denies it; RLS off allows everything granted.
  - Update policies need `using` (which rows) and `with check` (what the row may become), or users can move rows to another owner.
  - `using (true)` for `anon` or `authenticated` means everyone in that role.
- Views run with their owner's rights by default and skip RLS unless created `with (security_invoker = true)` (Postgres 15+).
- `security definer` functions run as their owner and skip RLS: they need their own checks and a fixed `search_path`.
- Function privileges: PostgreSQL lets `PUBLIC` execute every new function, and Supabase's default privileges in `public` also grant `anon` and `authenticated`. Only `revoke execute on function … from public, anon, authenticated` (or a schema that is not exposed) closes that; `grant … to service_role` alone does not.
- Grants: `grant ... to anon` or `to authenticated` widen access; check `revoke` after creating sensitive tables.

## 4. Sinks
- `.rpc('fn', args)` into functions that build SQL with `format()` or `execute` from arguments (CWE-89).
- `.or()` / `.filter()` strings assembled from user input (filter injection; CWE-943).
- Service-role client writes using ids from the request (no RLS backstop).
- Storage paths built from user input (`storage.from(b).upload(userPath)`, CWE-22).

## 5. Known pitfalls
1. Exposed table without RLS, or with a policy that does not compare `auth.uid()` to the owner column: CWE-862, CWE-863, ASVS v5.0.0-8.2.2, API1:2023 (checklist V1). Sources: https://supabase.com/docs/guides/database/postgres/row-level-security, https://nvd.nist.gov/vuln/detail/CVE-2025-48757
2. Policies with `using (true)` on private data, views without `security_invoker`, broad grants (V2).
3. `service_role` or secret key in client code or under `NEXT_PUBLIC_` / `VITE_`: CWE-798, ASVS v5.0.0-13.3.1 (V3). Source: https://supabase.com/docs/guides/api/api-keys
4. Server code authorizing with `getSession()` alone: CWE-287 / CWE-345. Source: https://supabase.com/docs/guides/auth/server-side
5. Tables of user records where users can update their own `role` or `is_admin` column through an update policy without column restrictions: CWE-915, ASVS v5.0.0-8.2.3 (V9).
6. Server routes that write with the secret or `service_role` key after checking only sign-in or membership, while the table's own policy for that operation requires a higher role: CWE-863, CWE-862 (V24).
7. `security definer` functions in an exposed schema that `anon` or `authenticated` may execute (default privileges, no revoke) and that do not check the caller themselves: CWE-862 (V25).
8. Storage `select` policies on `storage.objects` without a role and without a path predicate tied to the owner or tenant: every caller can list the bucket's objects: CWE-862, CWE-200 (V2).

## 6. Unknowns to ask
- RLS and policies created in the dashboard and absent from `migrations/`: mark such tables `needs_deployment_check`, and ask the user to confirm in the dashboard (Table Editor shows "RLS disabled") or to export the schema.
- Which schemas the deployed API exposes, and whether the secret key is set anywhere client-side in the hosting dashboard.
- Storage bucket public flags set in the dashboard.
