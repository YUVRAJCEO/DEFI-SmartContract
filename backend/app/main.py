from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes import auth, health, policy, projects, scans
from app.core.config import get_settings
from app.core.db import Base, engine
import app.models  # noqa: F401  (register tables)


@asynccontextmanager
async def lifespan(_: FastAPI):
    # Dev convenience only. Production uses Alembic migrations.
    if get_settings().app_env == "dev":
        Base.metadata.create_all(engine)
    yield


settings = get_settings()
app = FastAPI(title="DeFiSentinel API", version="0.1.0", lifespan=lifespan)
allow_origins = [
    origin.strip() for origin in settings.cors_allowed_origins.split(",") if origin.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allow_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
for r in (health.router, auth.router, projects.router, scans.router, policy.router):
    app.include_router(r, prefix="" if r is health.router else "/api/v1")
