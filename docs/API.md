# API v1 (OpenAPI at /docs)
| Method | Path | Min role |
|---|---|---|
| POST | /api/v1/auth/register, /auth/login | public |
| GET | /api/v1/auth/me | any member |
| POST | /api/v1/auth/members | admin |
| POST/GET | /api/v1/projects, GET /projects/{id} | developer / viewer |
| POST | /api/v1/projects/{id}/scans (multipart `file`) | developer |
| GET | /api/v1/projects/{id}/scans, /scans/{id}, /scans/{id}/findings?severity=&category=, /scans/{id}/summary, /scans/{id}/sarif, /scans/{id}/profile | viewer |
| GET | /healthz | public |
Multi-org users select the org with the `X-Org-Id` header.
| GET | /policy | viewer | Current org policy (or the default, flagged `is_default`) |
| PUT | /policy | admin | Replace the org's policy rules (partial override; merged over defaults); bumps version |
