"""FastAPI application factory and lifespan manager for SENTINEL-CL."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .api import (
    routes_auth,
    routes_chat,
    routes_continual,
    routes_health,
    routes_hunting,
    routes_intel,
    routes_ml,
    routes_reports,
    routes_sandbox,
    routes_scans,
)
from .core.config import PROJECT_ROOT, get_settings
from .core.database import Base, SessionLocal, engine
from .core.exceptions import register_exception_handlers
from .core.logging import configure_logging, get_logger
from .intelligence.families import seed_malware_families
from .ml.classifier import model_registry
from .models import ModelVersion, User
from .security.auth import UserRole, hash_password
from .security.headers import SecurityHeadersMiddleware
from .security.rate_limit import RateLimitMiddleware

logger = get_logger("sentinel.main")


def _run_migrations_or_init() -> None:
    """Apply Alembic migrations safely; fall back to metadata sync for in-memory test DBs."""
    settings = get_settings()
    if settings.database_url.endswith(":memory:"):
        Base.metadata.create_all(bind=engine)
        return
    alembic_ini = PROJECT_ROOT / "alembic.ini"
    if alembic_ini.exists():
        cfg = Config(str(alembic_ini))
        cfg.set_main_option("sqlalchemy.url", settings.database_url)
        command.upgrade(cfg, "head")
    else:
        Base.metadata.create_all(bind=engine)


def _startup_bootstrap() -> None:
    """Seed reference data, optional env-configured admin, and active ML artifact."""
    settings = get_settings()
    settings.storage_dir.mkdir(parents=True, exist_ok=True)
    settings.artifacts_dir.mkdir(parents=True, exist_ok=True)

    db = SessionLocal()
    try:
        seed_malware_families(db)

        if settings.bootstrap_admin_email and settings.bootstrap_admin_password:
            email = settings.bootstrap_admin_email.strip().lower()
            if not db.query(User).filter(User.email == email).first():
                db.add(
                    User(
                        email=email,
                        username=email.split("@")[0],
                        password_hash=hash_password(settings.bootstrap_admin_password),
                        role=UserRole.ADMIN.value,
                        is_active=True,
                    )
                )
                db.commit()

        # Load active ML model artifact if registered and present on disk
        active_mv = db.query(ModelVersion).filter(ModelVersion.is_active == True).first()  # noqa: E712
        if active_mv:
            art_path = Path(active_mv.artifact_path)
            if art_path.exists():
                meta = json.loads(active_mv.metadata_json) if active_mv.metadata_json else {}
                model_registry.load_artifact(
                    active_mv.version,
                    art_path,
                    expected_sha256=meta.get("artifact_sha256"),
                )
            else:
                logger.warning("Registered active model artifact missing on disk", extra={"extra_fields": {"version": active_mv.version}})
    finally:
        db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    settings.effective_jwt_secret()  # validates production JWT requirement early
    _run_migrations_or_init()
    _startup_bootstrap()
    logger.info("SENTINEL-CL initialized", extra={"extra_fields": {"env": settings.env, "auth_required": settings.auth_required}})
    yield
    model_registry.clear()
    logger.info("SENTINEL-CL shutdown complete")


def create_app() -> FastAPI:
    settings = get_settings()
    application = FastAPI(
        title="SENTINEL-CL API",
        description="AI Malware Intelligence, Static PE Forensics & Continual Learning Research Platform",
        version="3.0.0",
        docs_url="/api/docs",
        redoc_url="/api/redoc",
        lifespan=lifespan,
    )

    register_exception_handlers(application)

    application.add_middleware(SecurityHeadersMiddleware)
    application.add_middleware(RateLimitMiddleware)
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    # Register modular API routers
    for router in (
        routes_health.router,
        routes_auth.router,
        routes_scans.router,
        routes_ml.router,
        routes_continual.router,
        routes_intel.router,
        routes_hunting.router,
        routes_sandbox.router,
        routes_reports.router,
        routes_chat.router,
    ):
        application.include_router(router)

    # Serve static frontend assets
    frontend_dir = PROJECT_ROOT / "frontend"
    if frontend_dir.exists():
        css_dir = frontend_dir / "css"
        js_dir = frontend_dir / "js"
        if css_dir.exists():
            application.mount("/css", StaticFiles(directory=str(css_dir)), name="css")
        if js_dir.exists():
            application.mount("/js", StaticFiles(directory=str(js_dir)), name="js")

    @application.get("/{full_path:path}", include_in_schema=False)
    def serve_frontend(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found.")
        index = frontend_dir / "index.html"
        if index.exists():
            return FileResponse(str(index))
        raise HTTPException(status_code=404, detail="Frontend assets not found.")

    return application


app = create_app()
