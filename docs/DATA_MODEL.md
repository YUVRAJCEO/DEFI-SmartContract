# Data model (implemented in Phase 1)
```mermaid
erDiagram
  ORGANIZATIONS ||--o{ MEMBERSHIPS : has
  USERS ||--o{ MEMBERSHIPS : joins
  ORGANIZATIONS ||--o{ PROJECTS : owns
  PROJECTS ||--o{ SCANS : has
  SCANS ||--o{ FINDINGS : produces
  ORGANIZATIONS ||--o{ AUDIT_LOGS : records
```
Planned: components, contracts, finding_evidence, finding_relationships, dependencies, security_gaps,
attack_paths, test_runs, execution_traces, ml_models, ml_predictions, investigations, policies, policy_results, reports.
