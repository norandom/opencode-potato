# Stack recipe: Next.js

## 1. Detect
- `"next"` in `dependencies` of a `package.json`; an `app/` or `pages/` folder (also under `src/`); `next.config.(js|mjs|ts)`.
- Note the version of `next` (package.json, lockfile): it matters for pitfall 3.

## 2. Entry points
Search from the repository root (ripgrep shown; with grep, use `grep -rnE` and `--include`).

- **`route` (App Router handlers)** (`**/app/**/route.{ts,tsx,js,jsx}`): `rg -n --glob '**/app/**/route.*' '^export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b'` and `'^export\s+const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b'`
- **`server_action`** (files or functions marked `"use server"`): `rg -n "^\s*['\"]use server['\"]"`. File-level: every exported async function in the file is an action. Inline: the enclosing function is an action.
- **`route` (Pages Router API)** (every file under `**/pages/api/**`): one default export serves every method unless it checks `req.method`
- **`admin_page`** (`**/app/**/admin/**/page.*`, `**/pages/admin/**`): then find the actions and routes the page calls
- **cross-cutting guard** (`middleware.(ts|js)` or `proxy.(ts|js)` at the root or in `src/`): read `export const config = { matcher: ... }` and any path checks inside
- **`webhook`** (route handlers handling provider events): `rg -n -i 'webhook|stripe-signature|constructEvent|svix'`
- **`job`** (`crons` in `vercel.json`; routes they call): `rg -n '"crons"' vercel.json`
- **`llm_tool`** (AI SDK tools and model routes): `rg -n 'tool\(\{|tools:\s*\{|generateText|streamText'`

Trigger naming: `GET /api/albums/[albumId]`, `POST (action) renameAlbum`, `GET /settings (page)`.

Route path from file path: `app/api/albums/[albumId]/route.ts` serves `/api/albums/[albumId]`; folders in parentheses (`(dashboard)`) do not appear in the URL; `@slot` folders are parallel routes.

## 3. Auth primitives and gaps
- Common primitives: `auth()` (Auth.js), `getServerSession`, `currentUser()` / `auth()` (Clerk), Supabase `auth.getUser()` (see `supabase.md`), a project helper such as `verifySession()` or `getSessionUser()` in a data access layer (`lib/dal.ts`, `server/auth.ts`).
- **Server actions are public endpoints.** Each one can be called with a direct POST, whatever page shows it. A check in the page, layout or a client component does not protect it. Each action needs its own authentication and authorization, or a data access layer function that does both. (Next.js data security guide.)
- **Layouts do not re-run on every navigation** and do not guard route handlers: never treat a layout check as authorization.
- **Middleware is a first filter, not the authorization layer.** Its matcher often excludes `/api`, static paths or new folders; keep a check next to the data.
- Route handlers do not inherit anything from pages: each exported method needs its own check.
- `"use client"` files run in the browser: any check there is UX only.
- Env variables starting with `NEXT_PUBLIC_` are inlined into client bundles.
- `import "server-only"` marks modules that must never reach the client; its absence in a module that reads secrets is a hardening note.

## 4. Sinks
- Database through ORMs (Prisma `$queryRawUnsafe`, `$executeRawUnsafe`, Drizzle `sql.raw`), Supabase (`supabase.md`).
- `dangerouslySetInnerHTML`, Markdown renderers with raw HTML enabled (`rehype-raw`, `allowDangerousHtml`).
- `redirect()` and `NextResponse.redirect()` with a URL from search params.
- `fetch()` in route handlers and actions with a URL from input; Next.js image `remotePatterns` with `hostname: '**'` (lets the image optimiser fetch any host).
- Server Components passing whole database records as props to client components (data sent to the browser; CWE-200).

## 5. Known pitfalls
1. Server action without its own check, relying on the page: CWE-862, ASVS v5.0.0-8.2.1 (checklist V6). Source: https://nextjs.org/docs/app/guides/data-security
2. Middleware or proxy as the only protection: CWE-863, ASVS v5.0.0-8.3.1 (V7). Source: https://nextjs.org/blog/cve-2025-29927
3. CVE-2025-29927: on self-hosted Next.js before 12.3.5, 13.5.9, 14.2.25 and 15.2.3, middleware could be skipped. If the app relies on middleware alone and runs one of those versions, raise severity and recommend upgrading plus a check in the handler. Source: https://nvd.nist.gov/vuln/detail/CVE-2025-29927
4. Action or route taking an id from the form or URL without an ownership filter: CWE-639, ASVS v5.0.0-8.2.2, API1:2023 (V8).
5. Secrets in `NEXT_PUBLIC_*`: CWE-798, ASVS v5.0.0-13.3.1 (V3).

## 6. Unknowns to ask
- Deployment protection (Vercel Authentication, password protection, a WAF, an auth proxy) is not visible in the code: ask, never assume.
- Environment values set in the hosting dashboard: names may be in code, values are not.
- Whether preview deployments are public.
