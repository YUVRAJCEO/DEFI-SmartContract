# DEFI-SmartContract

DeFiSentinel is an AI-assisted smart contract and DeFi security platform built to detect, verify, correlate, prioritize, and explain vulnerability risk before a protocol ships.

This repository contains the local product dashboard, FastAPI backend, Docker-based stack, and security workflow tooling for a real DeFi security demo.

---

## Demo status

The project is set up for a local product demo:

- Frontend dashboard: http://localhost:3000
- API: http://localhost:8000
- Health endpoint: http://localhost:8000/healthz

The frontend includes:

- project intake / upload flow
- security posture summary
- scan history
- findings table
- policy and risk visibility
- system health status

---

## Quick start

Create the environment values, then start the full stack with Docker Compose:

```bash
cp .env.example .env
# update secret values such as JWT_SECRET and CORS settings

docker compose up -d --build
```

Then open:

- http://localhost:3000 for the dashboard
- http://localhost:8000/docs for the FastAPI docs

If you want to run the backend tests directly:

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -e .
pytest -q
```

---

## Architecture overview

The platform combines these layers:

- frontend/ — Next.js dashboard for product presentation and project overview
- backend/app/ — FastAPI application, auth, tenant logic, models, scan workflow, findings, and policy
- backend/app/services/ — analysis, profiling, verification, risk, and sandbox orchestration
- backend/app/findings/ — normalized findings schema and adapters
- backend/app/intelligence/ — risk, attack paths, gaps, and correlations
- backend/app/ml/ — priority models and anomaly logic
- sandbox-images/ — Docker images for isolated scanner execution
- examples/vulnerable-vault/ — vulnerable sample project for end-to-end demonstration

---

## Current capabilities

### Security workflow

- secure ZIP ingestion and quarantine
- project profile extraction
- scan pipeline states using SQLAlchemy-backed workflow records
- normalized findings model with severity and evidence tracking
- risk and policy evaluation stages
- API endpoints for scan, findings, and policy access

### Smart-contract focus

- Solidity-oriented detection logic and scanning flow
- verification patterns for exploitability and vulnerable logic checks
- evidence-backed scoring and policy outcomes

### Product features

- responsive dashboard UI for a security product demo
- project intake panel
- health and posture monitoring
- recent scans and findings views
- modern presentation suitable for demos and stakeholder reviews

---

## Local stack

The repo includes a Docker Compose stack for local development:

```bash
docker compose ps
docker compose logs -f web
docker compose logs -f api
```

Services include:

- Postgres
- Redis
- API
- Worker
- Web dashboard

---

## Project structure

```text
.
├── backend/
│   ├── app/
│   ├── tests/
│   ├── pyproject.toml
│   └── alembic.ini
├── frontend/
│   ├── app/
│   ├── package.json
│   └── Dockerfile
├── sandbox-images/
├── examples/
├── docs/
├── scripts/
├── docker-compose.yml
├── .env.example
├── Makefile
├── README.md
└── LICENSE
```

---

## Verification and status

The current setup was validated with the following checks:

```bash
cd frontend && npm run build
```

This completed successfully with a production Next.js build.

For running the stack:

```bash
docker compose up -d --build
```

The app is intended to be run locally and showcased in a browser for demo and product presentation.

---

## Roadmap

Planned next steps:

1. connect the dashboard to real backend project and scan APIs
2. add auth/session-backed project flows
3. wire real upload and findings drill-down to backend data
4. extend the platform with richer policy and reporting views
5. prepare production deployment and CI/CD hardening

---

## Documentation

Additional project documentation lives in the docs folder:

- API reference
- data model documents
- threat model
- backlog and architecture decisions

This README is intentionally focused on getting the project running locally and presenting the platform clearly for demo and collaboration.
