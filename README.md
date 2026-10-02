# DEFI-SmartContract

DeFiSentinel is an AI-assisted security platform for smart contracts and DeFi protocols. It is designed to detect vulnerabilities, verify exploitability, correlate findings into attack paths, prioritize risk, and enforce policy before a protocol ships.

This repository includes the backend security engine, local Docker stack, and a product-style dashboard built to showcase the system in a browser.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Next.js-15-000000?logo=nextdotjs&logoColor=white" alt="Next.js" />
  <img src="https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white" alt="Docker Compose" />
</p>

---

## Why this project exists

DeFi protocols move quickly, but security is often bolted on too late. DeFiSentinel was built to tighten that loop:

- ingest a protocol or smart contract bundle
- profile the project and detect likely risk areas
- run targeted security checks
- verify exploitable behavior in a controlled environment
- correlate findings into higher-order attack paths
- prioritize the most relevant issues
- make policy decisions with clear traceability

---

## Product demo

The app is set up for a local product demo and is designed to feel like a real security console.

- Frontend dashboard: http://localhost:3000
- API: http://localhost:8000
- Health endpoint: http://localhost:8000/healthz
- Swagger docs: http://localhost:8000/docs

The dashboard currently includes:

- project intake / upload panel
- security posture overview
- scan history
- findings table
- risk and policy visibility
- monitor-style health status

---

## Quick start

Create the local environment file and start the stack:

```bash
cp .env.example .env
# update secret values such as JWT_SECRET and CORS settings

docker compose up -d --build
```

Then open the app:

- http://localhost:3000 for the dashboard
- http://localhost:8000/docs for the API docs

For backend-only development:

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -e .
pytest -q
```

---

## Architecture overview

The project combines multiple layers that reflect a real audit workflow:

- frontend/ — Next.js dashboard for product presentation and monitoring
- backend/app/ — FastAPI backend with auth, tenant context, models, scan workflow, findings, and policy
- backend/app/services/ — analysis, profiling, verification, risk scoring, and sandbox orchestration
- backend/app/findings/ — normalized finding schema and engine adapters
- backend/app/intelligence/ — attack paths, gaps, correlations, and risk logic
- backend/app/ml/ — anomaly and priority-model logic
- sandbox-images/ — isolated execution environments for scanners and security checks
- examples/vulnerable-vault/ — intentionally vulnerable sample project used for demonstration

---

## Key capabilities

### Security workflow

- secure ZIP ingestion and quarantine
- project profiling and ecosystem detection
- scan lifecycle tracking with SQLAlchemy-backed states
- normalized findings model with severity, confidence, and evidence metadata
- policy-aware evaluation and risk triage
- API endpoints for scan, findings, and decision access

### Smart contract focus

- Solidity-oriented detection logic and workflow handling
- exploit verification patterns for vulnerable logic
- evidence-based scoring and verification workflow

### Product features

- clean security dashboard UI
- project upload experience
- findings and scan aggregation views
- responses shaped for product demos and stakeholder review

---

## Local stack

This repo includes a local Docker Compose stack:

```bash
docker compose ps
docker compose logs -f web
docker compose logs -f api
```

Included services:

- Postgres
- Redis
- API
- Worker
- Web dashboard

---

## Repository structure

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
├── .gitignore
└── LICENSE
```

---

## Verification

The current frontend build was validated successfully:

```bash
cd frontend && npm run build
```

This completed with a successful production build for the Next.js dashboard.

The Docker stack can be rebuilt with:

```bash
docker compose up -d --build
```

---

## Roadmap

Planned improvements for the next phase:

1. connect the dashboard to real backend project and scan APIs
2. add authenticated project lifecycle flows
3. wire upload and findings drill-down to live backend data
4. improve policy visualization and reporting
5. prepare production deployment and CI/CD hardening

---

## Documentation

Additional product and architecture notes are available in the docs section:

- API reference
- threat model
- data model
- backlog and architecture decisions

---

## License

This project is provided for educational and demo purposes. Please review the repository license before production use or redistribution.
