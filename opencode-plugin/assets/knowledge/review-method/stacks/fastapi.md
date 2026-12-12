# Stack recipe: FastAPI

## 1. Detect
- `fastapi` in `pyproject.toml`, `requirements*.txt` or `Pipfile`; `FastAPI(` in the code.

## 2. Entry points
- **`route`**: `rg -n "^\s*@\w+\.(get|post|put|patch|delete|options|head|api_route)\("`
- **`ws`**: `rg -n "^\s*@\w+\.websocket\("`
- **routers**: `rg -n "APIRouter\("` (read `prefix=` and `dependencies=`) and `rg -n "include_router\("` (read `prefix=` and `dependencies=` there too)
- **`upload`**: `UploadFile|File\(` in handler signatures
- **`job`**: `rg -n "@app\.on_event|lifespan|BackgroundTasks|APScheduler|@shared_task|@periodic_task|celery"`
- **`webhook`**: `rg -n -i 'webhook|stripe-signature|construct_event|svix'`
- **mounted apps**: `rg -n "\.mount\("` (sub-applications and static files)

The full path is: the `include_router` prefix, plus the `APIRouter` prefix, plus the decorator path. Decorators often span several lines: read the router files. For an exact list, `python-routes.md` has an optional read-only lister.

## 3. Auth primitives and gaps
- Dependencies: `Depends(get_current_user)` or `Security(...)` in the handler signature, in `APIRouter(dependencies=[...])`, in `include_router(..., dependencies=[...])` or in `FastAPI(dependencies=[...])`. A dependency guards a route only if it is on one of those levels for that route. Read the dependency: does it raise `HTTPException` on failure, and does it verify the token (signature, expiry, audience) rather than decode it?
- Authentication only gives a user. Authorization needs a comparison with the object: `item.owner_id == user.id`, or a query filtered by `user.id`.
- `OAuth2PasswordBearer` only extracts the token; it verifies nothing by itself.
- Pydantic input models limit which fields a client can set; `**payload.dict()` / `model_dump()` into an ORM model with fields such as `role` or `owner_id` reopens mass assignment. `response_model` limits what is returned; returning ORM objects without one can leak fields.

## 4. Sinks
- SQLAlchemy `text(f"...")`, `session.execute(f"...")`, `.execute("..." % x)` (CWE-89).
- `FileResponse(path)` with request data, `open()` with request data (CWE-22).
- `RedirectResponse(url)` with request data (CWE-601).
- `HTMLResponse` with request or model data (CWE-79).
- `httpx` / `requests` with request URLs (CWE-918).
- `subprocess` with `shell=True`, `os.system` (CWE-78); `pickle.loads`, `yaml.load` (CWE-502).

## 5. Known pitfalls
1. A router included without the dependencies its siblings use: CWE-862, ASVS v5.0.0-8.2.1 (checklist V10).
2. `/items/{item_id}` handlers that load by id without an owner filter: CWE-639, ASVS v5.0.0-8.2.2, API1:2023 (V8).
3. `CORSMiddleware(allow_origins=["*"], allow_credentials=True)` or `allow_origin_regex=".*"` with credentials: CWE-942, ASVS v5.0.0-3.4.2 (V23).
4. JWT decoded with verification turned off (`options={"verify_signature": False}`) or without fixing `algorithms`: CWE-347.
5. Update endpoints accepting the full model including `role` or `is_admin`: CWE-915, API3:2023 (V9).

## 6. Unknowns to ask
- Gateway or proxy authentication in front of the app.
- Which `root_path` or mount prefix the deployment uses.
