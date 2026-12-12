# Stack recipe: Express (and similar Node routers)

## 1. Detect
- `"express"` in `package.json` dependencies (similar shape: `koa-router`, `fastify`, `hono`; the same method applies, with their own route syntax and a medium confidence cap).

## 2. Entry points
- **`route`**: `rg -n "\b(app|router)\.(get|post|put|patch|delete|all|use)\(\s*['\"\x60]"`
- **router mounting**: `rg -n "\b(app|router)\.use\(\s*['\"\x60][^'\"\x60]*['\"\x60]\s*,"`: the path prefix plus the router's own paths give the full route
- **`route` (chained)**: `rg -n "\.route\(\s*['\"\x60]"` followed by `.get(` / `.post(` on the next lines
- **`upload`**: `multer|formidable|busboy`
- **`ws`**: `rg -n "socket\.io|new WebSocketServer|ws\.on\('connection'|io\.on\('connection'"`
- **`webhook`**: `rg -n -i 'webhook|stripe-signature|constructEvent|svix'`
- **`job`**: `node-cron|cron\.schedule|bull|bullmq|agenda`

Multi-line registrations escape single-line patterns: open the router files and read every registration.

## 3. Auth primitives and gaps
- Middleware between the path and the handler are guards: `router.get('/x', requireAuth, requireAdmin, handler)`. Read each one: does it end the request on failure (`return res.status(401)...`), or just call `next()` anyway?
- `app.use(requireAuth)` applies only to routes registered **after** it, and `router.use(mw)` only to that router. Check the order in the file.
- `passport.authenticate(...)`, `express-jwt` / `jwt.verify`, `express-session` with `req.session.user`: confirm the token or session is verified on the server, and that the JWT verification fixes the algorithm and checks expiry.
- Role or identity checks reading `req.body.role`, a query parameter or a custom request header that the client can set take identity from the client (CWE-602).
- Error handlers that call `next()` after an auth failure can fall through to the handler.

## 4. Sinks
- `Model.update(req.body)`, `Object.assign(record, req.body)`, `{ ...req.body }` into ORM writes (mass assignment, CWE-915).
- `db.query(\`... ${req.query.x}\`)`, `knex.raw`, `sequelize.query` (CWE-89).
- `res.sendFile(path.join(dir, req.params.name))`, `fs.*` with request data (CWE-22).
- `res.redirect(req.query.next)` (CWE-601).
- `child_process` (CWE-78); `fetch` / `axios` with request URLs (CWE-918).
- `res.send()` of HTML built from input (CWE-79).

## 5. Known pitfalls
1. A route registered before `app.use(requireAuth)`, or on a router mounted without it, while its siblings are protected: CWE-862, ASVS v5.0.0-8.2.1 (checklist V10).
2. Ownership not checked on `/:id` routes: CWE-639, ASVS v5.0.0-8.2.2, API1:2023 (V8).
3. `cors({ origin: true, credentials: true })` or reflecting the `Origin` header with credentials: CWE-942, ASVS v5.0.0-3.4.2 (V23).
4. Webhook route using `express.json()` before signature verification, so the raw body is lost and verification is skipped or broken: CWE-345 (V13). Source: https://docs.stripe.com/webhooks
5. Admin routes guarded only by a front-end check: CWE-602 (V5).

## 6. Unknowns to ask
- A reverse proxy, API gateway or platform auth in front of the app (not in the repository).
- Which routes are exposed publicly versus on an internal network.
