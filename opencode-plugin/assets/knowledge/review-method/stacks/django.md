# Stack recipe: Django and Django REST framework

## 1. Detect
- `django` (and `djangorestframework`) in Python dependencies; `manage.py`; `settings.py` with `INSTALLED_APPS`.

## 2. Entry points
- **`route`**: in `**/urls.py`: `rg -n "\b(re_)?path\(" --glob '**/urls.py'` and `rg -n "include\(" --glob '**/urls.py'` (follow each include to build full paths)
- **DRF**: `rg -n "@api_view|ViewSet\b|APIView\b|GenericAPIView|router\.register\("`
- **`admin_page`**: `admin.site.urls` (Django admin), custom admin views
- **`job`**: `@shared_task|@periodic_task|celery|management/commands/`
- **`webhook`**: `rg -n -i 'webhook|stripe-signature|construct_event|svix'`
- **`upload`**: `request\.FILES|FileField|ImageField`

`python-routes.md` has an optional read-only lister for `urlpatterns`.

## 3. Auth primitives and gaps
- Function views: `@login_required`, `@permission_required`, `@user_passes_test`; class views: `LoginRequiredMixin`, `PermissionRequiredMixin`, `UserPassesTestMixin` (mixins must come first in the base class list).
- Django 5.1+: `django.contrib.auth.middleware.LoginRequiredMiddleware` in `MIDDLEWARE` requires login everywhere except views marked `@login_not_required`; check both.
- DRF: `permission_classes` on the view, else `REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"]` in settings. **DRF's default is `AllowAny`.** A view's own `permission_classes` (and `authentication_classes`) **replaces** the settings default rather than adding to it: `permission_classes = [IsOwner]` on a viewset drops a global `IsAuthenticated`. Check every `APIView`, viewset and `@permission_classes` decorator for an explicit authentication requirement. `IsAuthenticated` is authentication only; object-level checks need `has_object_permission` (only called by `get_object()`) or a queryset filtered by `request.user` in `get_queryset`.
- `@csrf_exempt` removes CSRF protection: each use needs a reason (webhooks with signature checks are a valid one).
- Serializers with `fields = "__all__"` or writable `role`, `is_staff`, `owner` fields allow mass assignment; `read_only_fields` fixes it.

## 4. Sinks
- `.raw(`, `.extra(`, `cursor.execute(f"...")`, `RawSQL(` (CWE-89).
- `mark_safe(`, `|safe`, `format_html` misuse, `{% autoescape off %}` (CWE-79).
- `open(`, `FileResponse(`, `send_file` with request data (CWE-22).
- `HttpResponseRedirect(request.GET[...])` without `url_has_allowed_host_and_scheme` (CWE-601).
- `requests` / `httpx` with request URLs (CWE-918); `subprocess` with `shell=True` (CWE-78); `pickle.loads` (CWE-502).

## 5. Known pitfalls
1. DRF views without `permission_classes` while the default is `AllowAny`: CWE-862, ASVS v5.0.0-8.2.1 (checklist V6).
2. `get_queryset` returning `Model.objects.all()` on user-owned data: CWE-639, ASVS v5.0.0-8.2.2, API1:2023 (V8).
3. Serializers exposing or accepting privileged fields: CWE-915, CWE-213, API3:2023 (V9).
4. `DEBUG = True`, a hard-coded `SECRET_KEY`, or `ALLOWED_HOSTS = ["*"]` in production settings: CWE-489, CWE-798 (V15).
5. `CORS_ALLOW_ALL_ORIGINS = True` with `CORS_ALLOW_CREDENTIALS = True`: CWE-942 (V23).

## 6. Unknowns to ask
- Which settings module production uses (`DJANGO_SETTINGS_MODULE`), and its environment values.
- A proxy or SSO in front of the admin.
