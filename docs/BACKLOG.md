# Backlog
## Phase 1 leftovers
- [ ] Login/register/dashboard screens in Next.js  - [ ] Rate limiting (login, upload)
- [ ] Initial Alembic migration  - [ ] Refresh tokens / token revocation  - [ ] Postgres RLS
## Phase 2 - Ingestion (DONE: core)
- [x] Safe extraction  - [x] Project profiler  - [x] Analyzer planner  - [x] Sandbox command builder + runner
- [ ] Build & publish sandbox images (semgrep, gitleaks, trivy, checkov, foundry) with pinned versions
- [ ] Separate credential-free runner service (worker currently does static extract/profile only)
- [ ] GitHub repository ingestion (allow-listed egress, shallow clone, pinned commit SHA)
- [ ] S3-compatible artifact store + scheduled quarantine cleanup
## Phase 3 - Core security (DONE: core)
- [x] Normalized schema, dedup, SARIF export  - [x] Adapters (Semgrep, Bandit, Gitleaks, Trivy, Checkov, pip-audit)
- [x] Built-in secrets / Dockerfile / GitHub Actions detectors  - [x] Orchestrator with per-engine status
- [ ] Run the real engines end to end (needs built images + a runner service with Docker access)
- [ ] Record scanner versions in scan metadata (reproducibility)  - [ ] Finding triage states (false positive / accepted risk)
- [ ] Cross-tool dedup (Phase 5 correlation)  - [ ] Real-world false-positive review on benchmark fixtures

## Phase 4 - Smart contracts (DONE: core)
- [x] Solidity parser  - [x] Detectors  - [x] Slither adapter/engine  - [x] Test generation + project test selection
- [x] Verified / unverified / not-attempted states, surfaced in SARIF and `/summary`
- [ ] Build and validate `foundry` and `slither` images against real projects (templates are UNVERIFIED)
- [ ] Run the parser/detectors against a corpus of real contracts; measure false positives (Phase 8 benchmark)
- [ ] More generators: oracle manipulation, ERC-4626 inflation, flash-loan scenarios (needs Anvil fork mode)
- [ ] Fuzz / invariant tests (`forge test` invariants) as a verification method  - [ ] Anvil-based local-chain attack simulations
- [ ] Proxy/upgradeability detectors (storage collisions, unprotected upgradeTo)

## Phase 5 - Intelligence (DONE: core)
- [x] Evidence correlation (Project -> Component -> Function -> Finding)  - [x] Attack paths (potential/observed/verified)
- [x] Security-gap engine  - [x] Deterministic risk engine
- [ ] Persist chains/paths/gaps as real rows (currently scan.metadata JSON; fine for now, a dedicated
      table matters once cross-scan trend queries are needed)
- [ ] Richer correlation: cross-file call graphs, not just same-component matches

## Phase 6 - ML & AI (DONE: core, with substitutions — see README "Honest status")
- [x] Isolation Forest, implemented from scratch on numpy (`app/ml/anomaly.py`) - tested, NOT wired
      into live scans (no real behavioral/transaction data source exists yet; see below)
- [x] Priority model: logistic regression from scratch + linear SHAP-equivalent explanations
      (`app/ml/priority_model.py`), trained on a small hand-labeled synthetic set, wired into
      RISK_ASSESSMENT for every scan
- [x] RAG: TF-IDF + cosine retrieval (`app/ai/rag.py`) over a curated SWC/CWE corpus
- [x] Evidence-grounded AI Investigator (`app/ai/investigator.py`): schema-validated, provider-neutral,
      fails closed to a deterministic offline provider on any hallucination/malformed-output/provider
      error; wired into RISK_ASSESSMENT for the top-N findings by priority score
- [x] Prompt-injection resistance: untrusted finding/repo content only ever goes in the data block,
      never the system prompt (tested); AI Security Controls checklist implemented in `investigator.py`
- [ ] Swap in scikit-learn/XGBoost/SHAP/pgvector once available (same call shapes; additive change)
- [ ] Behavioral feature collection pipeline (tx value, gas, selector, caller frequency, ...) - needed
      before the Isolation Forest can run on anything real
- [ ] Retrain the priority model on real analyst triage decisions instead of the synthetic seed set
- [ ] Wire a real hosted-LLM provider (`AnthropicProvider` is written but untested - no network here)

## Phase 7 - Product (PARTIAL: policy + CI done, dashboard/CLI/repo-ingestion not started)
- [x] Policy engine (PASS/WARN/BLOCK), per-org rules, admin-only updates, audit-logged
- [x] CI/CD gate script + example consumer workflow  - [x] SARIF already wired (Phase 3)
- [ ] Dashboard (Next.js) for findings/attack-paths/gaps/risk/policy
- [ ] CLI  - [ ] GitHub repository ingestion (vs. ZIP-only today)
- [ ] Remediation comparison between scans  - [ ] Finding triage (false positive / accepted risk) in the UI

## Phase 8 - Production (NOT STARTED)
- [ ] Kubernetes manifests, worker autoscaling  - [ ] OpenTelemetry tracing/metrics/logging backend
- [ ] AWS-oriented deployment (managed Postgres/Redis/S3, IAM, secrets)
- [ ] DeFiSentinel security benchmark corpus + published precision/recall/F1/FPR/FNR results
- [ ] Load testing (upload limits, queue pressure, worker timeouts)
