"""FastAPI application factory."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__, filters
from .config import Settings
from .db import init_db, make_engine, make_session_factory
from .errors import ApiError
from .routers import audit, auth, children, commands, dashboard, enroll, events, policy, reports, requests, ws
from .security import RateLimiter
from .services.hub import Hub
from .services.retention import purge_old_data

log = logging.getLogger("openguard.server")

STRICT_CSP = ("default-src 'self'; script-src 'self' https://unpkg.com; style-src 'self'; img-src 'self' data:; "
              "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
DOCS_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
            "frame-ancestors 'none'")
DOC_PATHS = ("/docs", "/redoc", "/openapi.json")
STATUS_CODES = {400: "invalid_request", 401: "unauthorized", 403: "forbidden", 404: "not_found",
                405: "method_not_allowed", 409: "conflict", 422: "invalid_request", 429: "rate_limited"}


def _is_api(path: str) -> bool:
    return path.startswith("/api/") or path in DOC_PATHS


def build_templates(settings: Settings) -> Jinja2Templates:
    t = Jinja2Templates(directory=str(settings.templates_dir))     # autoescape is on for .html
    filters.install(t.env)
    return t


async def _retention_loop(app: FastAPI) -> None:
    await asyncio.sleep(60)
    while True:
        try:
            def run() -> dict:
                with app.state.session_factory() as db:
                    s = app.state.settings
                    return purge_old_data(db, days=s.retention_days, audit_days=s.audit_retention_days)
            counts = await asyncio.to_thread(run)
            log.info("retention purge: %s", counts)
        except Exception:  # noqa: BLE001
            log.exception("retention purge failed")
        await asyncio.sleep(3600)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = make_engine(settings.db_url)
    init_db(engine)                                    # create_all (default); `manage migrate` uses Alembic

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.hub.bind_loop(asyncio.get_running_loop())
        task = asyncio.create_task(_retention_loop(app)) if settings.run_background_jobs else None
        yield
        if task:
            task.cancel()
        app.state.hub.bind_loop(None)
        engine.dispose()

    app = FastAPI(title="OpenGuard Kids", version=__version__, lifespan=lifespan,
                  description="Parental screen-time control. Agent API: /api/v1/*, parent API: /api/v1/parent/*. "
                              "To try writes in Swagger: POST /auth/login, then click Authorize and paste csrf_token.")
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = make_session_factory(engine)
    app.state.hub = Hub()
    app.state.limiter = RateLimiter()
    app.state.templates = build_templates(settings)

    # ------------------------------------------------------------ middleware
    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        path = request.url.path
        h = response.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["Content-Security-Policy"] = DOCS_CSP if path in DOC_PATHS else STRICT_CSP
        if not path.startswith("/static"):
            h["Cache-Control"] = "no-store"
        if request.url.scheme == "https":
            h["Strict-Transport-Security"] = "max-age=31536000"
        return response

    # -------------------------------------------------------- error handling
    def respond(request: Request, status: int, code: str, detail, headers: dict | None = None):
        if _is_api(request.url.path):
            return JSONResponse({"error": code, "detail": detail}, status_code=status, headers=headers)
        if status == 401:
            return RedirectResponse("/login", status_code=303)
        pair = getattr(request.state, "web_session", None)
        return app.state.templates.TemplateResponse(
            request, "error.html", {"status": status, "detail": detail if isinstance(detail, str) else "Something went wrong.",
                                    "account": getattr(request.state, "account", None),
                                    "csrf_token": pair.csrf_token if pair else "", "flash": None},
            status_code=status, headers=headers)

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, exc: ApiError):
        return respond(request, exc.status, exc.code, exc.detail, exc.headers)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        return respond(request, exc.status_code, STATUS_CODES.get(exc.status_code, "server_error"),
                       str(exc.detail), getattr(exc, "headers", None))

    def _simple_errors(errors) -> list[dict]:
        return [{"loc": [str(p) for p in e.get("loc", ())], "msg": e.get("msg", "")} for e in errors]

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        return respond(request, 422, "invalid_request", _simple_errors(exc.errors()))

    @app.exception_handler(ValidationError)
    async def _pydantic_error(request: Request, exc: ValidationError):
        return respond(request, 422, "invalid_request", _simple_errors(exc.errors()))

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.exception("unhandled error on %s", request.url.path)
        return respond(request, 500, "server_error", "internal error")

    # ----------------------------------------------------------------- routes
    for r in (auth.router, children.router, enroll.router, events.router, policy.router, requests.router,
              audit.router, commands.router, reports.router, ws.router, dashboard.router):
        app.include_router(r)
    app.mount("/static", StaticFiles(directory=str(settings.static_dir)), name="static")

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return {"status": "ok"}

    return app
