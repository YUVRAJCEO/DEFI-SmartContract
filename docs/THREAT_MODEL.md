# Threat model (initial, STRIDE-style)
| Asset / boundary | Threat | Mitigation | Status |
|---|---|---|---|
| ZIP upload | Zip bomb, path traversal, symlink escape | Validator + extractor (real-byte counting, exclusive create, containment) | Done (tests) |
| Malicious project code | RCE on API/worker host | Profiler/extractor are static-only; execution-capable engines use hardened sandbox builder | Builder done; runner service next |
| Cross-tenant access | IDOR on projects/scans/reports | `org_id` scoping, 404 on foreign IDs, tests | Done (tests) |
| Privilege escalation | Viewer performs admin actions | Server-side `require_role`; only owners grant owner | Done (tests) |
| Credential attacks | Brute force, user enumeration | scrypt, uniform login error + dummy hash; add rate limiting | Rate limit TODO |
| LLM layer | Prompt injection from repo content | Treat repo as data, schema-validated output, no deploy authority | Phase 6 |
| Secrets | Leak to workers/LLM | Workers get no DB/cloud creds; redaction before LLM | Phase 2/6 |
| Audit | Repudiation | `audit_logs` on auth, projects, scans, transitions | Partial |
| Supply chain | Vulnerable deps / leaked secrets in this repo | CI: pip-audit, bandit, gitleaks, semgrep | Done |
| Scanner output | Malicious project influences tool output (huge files, symlinks, injection into reports) | Output only via `/output`; symlink + 50MB cap; curated field extraction, never raw passthrough | Done (tests) |
| Secret findings | Report/DB/LLM becomes a secret store | Adapters and detectors drop matched values; tests assert values never appear | Done (tests) |
| Engine failure | Silent coverage gaps read as "clean" | Per-engine status stored with the scan and shown in `/summary` | Done |
| Verification | Project tests / generated tests run attacker-influenced code | Only inside the sandbox; disabled unless `SANDBOX_ENABLED`; project copy in writable `/output`, workspace stays read-only; timeouts, caps | Done (builder); needs validated image |
| Verification | False "verified" claims | Verified only on an executed passing exploit test; regression test guards against pre-funded-attacker false positives | Done (tests) |
| Policy engine | A loose policy silently lets risk through | Deny-by-evidence defaults (block on critical-and-detected, or any verified attack path); rules are an explicit, versioned, audited override, not free text/code | Done (tests) |
| CI gate | A hung or unreachable API makes CI hang forever | `policy_gate.py` has an explicit `--timeout` and exits 3 (not 0) on timeout/error, so a broken gate fails closed in CI | Done |
| AI Investigator | Prompt injection via finding title/file path/repo content | Untrusted content interpolated only into the data block, never the system prompt (tested); offline default cannot execute instructions at all | Done (tests) |
| AI Investigator | Hallucinated fact, citation, or an unvalidated claim surfacing to a user | Schema validation requires the fingerprint to match a real finding in this scan and every reference to come from an actual RAG retrieval; any failure falls back to the deterministic offline provider | Done (tests) |
| ML priority model | Trained on synthetic labels, presented as if it were real-world-validated | README and BACKLOG explicitly label the training data as a small hand-labeled synthetic set, not analyst history | Done (docs) |
