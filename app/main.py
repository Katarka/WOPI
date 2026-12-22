"""FastAPI application factory + middleware (correlation id, CSP)."""

from __future__ import annotations

import contextlib
import uuid

from fastapi import FastAPI, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response
from starlette.staticfiles import StaticFiles

from app.config import Settings
from app.deps import Container, build_container
from app.logging_conf import configure_logging, correlation_id, get_logger, log
from app.routers import ui, wopi

logger = get_logger("app")


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        cid = request.headers.get("X-WOPI-CorrelationId") or uuid.uuid4().hex[:16]
        token = correlation_id.set(cid)
        try:
            response = await call_next(request)
        finally:
            correlation_id.reset(token)
        response.headers["X-WOPI-CorrelationId"] = cid
        return response


def create_app(settings: Settings | None = None, container: Container | None = None) -> FastAPI:
    settings = settings or (container.settings if container else None)
    if settings is None:
        from app.config import get_settings

        settings = get_settings()
    configure_logging(settings.log_level)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        c = app.state.container
        log(logger, 20, "startup", host=c.settings.host_base_url, discovery=c.settings.oos_discovery_url)
        # Warm the discovery cache once (non-fatal on failure).
        c.discovery.ensure_fresh()
        yield

    app = FastAPI(title="WOPI Host", version="1.0.0", lifespan=lifespan)
    app.state.container = container or build_container(settings)

    app.add_middleware(CorrelationIdMiddleware)

    # CSP allowing the OOS origin for framing.
    @app.middleware("http")
    async def csp_headers(request: Request, call_next):
        response = await call_next(request)
        oos = app.state.container.settings.oos_origin
        frame_src = "'self'" + (f" {oos}" if oos else "")
        response.headers.setdefault(
            "Content-Security-Policy",
            f"default-src 'self'; frame-src {frame_src}; img-src 'self' data:; "
            f"style-src 'self' 'unsafe-inline'; script-src 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    app.include_router(wopi.router)
    app.include_router(ui.router)

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        """Lightweight readiness probe used by the package postinst and ops."""
        return {"status": "ok", "version": app.version}

    if settings.static_dir:
        import os

        if os.path.isdir(settings.static_dir):
            app.mount("/static", StaticFiles(directory=settings.static_dir), name="static")

    return app
