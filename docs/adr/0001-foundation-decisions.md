# ADR-0001: Foundation decisions
- **Sync SQLAlchemy 2.0 + FastAPI** (threadpool) over async: simpler, Celery workers share the same models.
- **Row-level tenancy via `org_id`** on every tenant table, enforced in the query layer; add Postgres RLS later as defense in depth.
- **Role rank comparison** (viewer < developer < analyst < admin < owner) via `require_role()` dependency.
- **stdlib scrypt** for passwords to avoid native deps; revisit Argon2id if policy requires.
- **Uploads never touch the API process's execution path**: validate only (no extraction) in API; extraction/analysis in sandboxed workers (Phase 2).
- **Evidence levels** are first-class on findings: detected / suspected / verified / observed.
- **Alembic** owns schema in production; `create_all` only when `APP_ENV=dev`.
