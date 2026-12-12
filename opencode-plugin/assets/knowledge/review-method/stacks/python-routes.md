# Optional: list FastAPI and Django routes exactly

Single-line search patterns miss decorators and `path()` calls that span several lines. This short script reads every `.py` file with Python's own parser (`ast`) and prints routers, `include_router` calls, decorated route handlers and Django `path()` / `re_path()` entries, with `file:line`. It parses the source; it never imports or runs the user's code, and it needs only the standard library (Python 3.9 or later).

When to use it: a FastAPI or Django project with more than a handful of routes, if the harness lets you run a local command and the user agrees. In Vibe CLI, the command goes through the bash tool and asks for permission. If the user declines, the harness denies the command (headless runs may), or no Python is available, use the patterns in `fastapi.md` and `django.md` and read the router files.

How to run it: pass the script on standard input, with the repository root as the argument, and write nothing to disk:

```sh
python3 - . <<'PY'
import ast, os, sys

SKIP = {".git", "node_modules", ".venv", "venv", "env", "site-packages", "__pycache__", "migrations", "dist", "build"}
METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "api_route", "websocket"}

def text(node):
    try:
        return ast.unparse(node)
    except Exception:
        return "?"

def keyword(call, name):
    return next((text(k.value) for k in call.keywords if k.arg == name), "")

def first_string(call):
    if call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
        return call.args[0].value
    return keyword(call, "path") or "?"

def guards_in_signature(fn):
    defaults = fn.args.defaults + [d for d in fn.args.kw_defaults if d is not None]
    return [text(d) for d in defaults if "Depends(" in text(d) or "Security(" in text(d)]

root = sys.argv[1] if len(sys.argv) > 1 else "."
for folder, dirs, files in os.walk(root):
    dirs[:] = [d for d in dirs if d not in SKIP and not d.startswith(".")]
    for name in files:
        if not name.endswith(".py"):
            continue
        file = os.path.join(folder, name)
        where = os.path.relpath(file, root)
        try:
            tree = ast.parse(open(file, encoding="utf-8", errors="replace").read(), file)
        except SyntaxError:
            print(f"skipped\t{where}\tsyntax error")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call) and text(node.value.func).split(".")[-1] in ("APIRouter", "FastAPI"):
                print(f"router\t{text(node.targets[0])}\tprefix={keyword(node.value, 'prefix')}\tdependencies={keyword(node.value, 'dependencies')}\t{where}:{node.lineno}")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "include_router":
                included = text(node.args[0]) if node.args else keyword(node, "router")
                print(f"include\t{text(node.func.value)} <- {included}\tprefix={keyword(node, 'prefix')}\tdependencies={keyword(node, 'dependencies')}\t{where}:{node.lineno}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    if isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute) and decorator.func.attr in METHODS:
                        print(f"route\t{decorator.func.attr.upper()}\t{text(decorator.func.value)}\t{first_string(decorator)}\t{node.name}\tdependencies={keyword(decorator, 'dependencies')}\tsignature={guards_in_signature(node)}\t{where}:{decorator.lineno}")
            elif name == "urls.py" and isinstance(node, ast.Call) and text(node.func).split(".")[-1] in ("path", "re_path"):
                view = text(node.args[1]) if len(node.args) > 1 else keyword(node, "view")
                print(f"django\t{first_string(node)}\t{view}\t{where}:{node.lineno}")
PY
```

Reading the output (tab-separated):
- `router <var> prefix=… dependencies=… file:line`: an `APIRouter` or `FastAPI` object.
- `include <parent> <- <router> prefix=… dependencies=… file:line`: mounting; the full path is the include prefix, then the router prefix, then the route path, and the dependencies of every level apply.
- `route <METHOD> <router var> <path> <handler> dependencies=… signature=[…] file:line`: `signature` lists `Depends(...)` and `Security(...)` defaults in the handler's parameters.
- `django <route> <view> file:line`: follow `include('…')` to the next `urls.py`.
- `skipped <file> syntax error`: read that file by hand.

Example output on a small project:

```text
router	admin	prefix='/admin'	dependencies=[Depends(require_admin)]	app/main.py:4
include	app <- items.router	prefix='/v1'	dependencies=[Depends(get_current_user)]	app/main.py:7
route	GET	router	/{item_id}	read_item	dependencies=	signature=['Depends(get_current_user)']	app/api/items.py:3
route	POST	router	/	create	dependencies=	signature=[]	app/api/items.py:8
django	albums/<int:pk>/	views.AlbumDetail.as_view()	proj/urls.py:5
```

Here `POST /v1/items/` inherits `get_current_user` from the include on `app/main.py:7`, and `GET /health` (not shown) has no guard at any level.
