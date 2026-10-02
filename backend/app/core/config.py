from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: str = "dev"
    database_url: str = "postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinel"
    redis_url: str = "redis://localhost:6379/0"
    jwt_secret: str = "CHANGE_ME_IN_PRODUCTION"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60
    cors_allowed_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    artifact_dir: str = "./artifacts"
    workspace_dir: str = "/tmp/defisentinel-work"
    enqueue_scans: bool = True

    # External engines run inside the sandbox. Off by default: the worker must be able to reach a
    # Docker daemon, and host-path bind mounts require a dedicated runner (see docs/BACKLOG.md).
    sandbox_enabled: bool = False
    sandbox_image_prefix: str = "defisentinel/"
    sandbox_image_tag: str = "dev"
    engine_timeout_s: int = 900
    verify_timeout_s: int = 600
    max_verifications: int = 10

    investigator_enabled: bool = True
    max_investigations: int = 5

    # ZIP upload limits (Phase 2 hardens these further)
    max_zip_bytes: int = 50 * 1024 * 1024
    max_uncompressed_bytes: int = 500 * 1024 * 1024
    max_zip_files: int = 20_000
    max_compression_ratio: int = 100


@lru_cache
def get_settings() -> Settings:
    return Settings()
