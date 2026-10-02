# Interview prep: talking about DeFiSentinel

A guide for discussing this project in an interview. Organized by question type, with pointers to
the actual code so every claim here is checkable, not just rehearsed.

## The pitch (30 seconds)

> "DeFiSentinel is a security assessment platform: upload a project or smart contract, and instead
> of just running scanners and dumping alerts, it runs them through a pipeline — detect, verify,
> correlate, prioritize, investigate, decide. The core idea I was strict about: never claim
> something is more certain than the evidence supports. A static finding stays 'detected' until a
> Foundry exploit test actually reproduces it — only then does it become 'verified.' That
> distinction runs through the whole system, down into the ML layer and the CI policy gate."

Have a 2-minute and a 5-minute version ready. A strong 30-second answer usually gets a "tell me
more" — don't pad it preemptively.

## "Walk me through the architecture"

Know this flow cold (`app/models/entities.py::ScanStatus`, enforced by `app/services/scan_state.py`):

```
CREATED → QUEUED → PREPARING → ANALYZING → VERIFYING → CORRELATING → RISK_ASSESSMENT → POLICY_EVALUATION → COMPLETED
```

Mention unprompted:
- It's a real state machine, not status strings — illegal transitions raise
  (`InvalidTransition`), every transition is audited, failures retry 3x then move to
  `DEAD_LETTER` instead of hanging forever.
- Each stage's output lands in `scan.metadata` and has its own endpoint (`/profile`, `/findings`,
  `/attack-paths`, `/policy`, ...) — a scan is inspectable mid-flight, not a black box.
- One broken engine never sinks the whole scan — `app/services/analyze.py` records per-engine
  status (`ok/failed/skipped/not_implemented`) and keeps going.

## Security-specific questions (this project invites these — expect them)

**"How do you handle untrusted uploads?"**
Layered, in order: quarantine with a server-generated filename (never the client's), a streaming
size cap during upload, then `app/services/zip_validator.py` checks path traversal, symlinks,
encrypted entries, and compression ratio (zip bombs) — all *before* anything is extracted.
Extraction itself (`extractor.py`) re-validates and counts real decompressed bytes as they stream
out, because a zip's header can lie about size.

**"Why not just run the scanner directly on the uploaded code?"**
Your sandbox story. Walk through `app/services/sandbox.py`: no network, read-only root, all
capabilities dropped, non-root user, resource/pid/time limits, no Docker socket. Mention you
specifically rejected mounting the Docker socket into the worker as a shortcut — a compromised
worker could then spawn arbitrary containers, defeating the point.

**"How do you prevent cross-tenant data leaks?"**
Every query scoped by `org_id`; a foreign tenant's ID returns 404, never 403. Conscious choice: a
403 confirms the resource *exists* in another org, which is itself a leak. Backed by
`test_tenant_isolation` in `tests/test_api.py`.

**"What's the most interesting attack you worried about in your own design?"**
Mount-option injection in the sandbox command builder — a workspace path like
`/tmp/a,dst=/etc` could inject extra Docker mount flags. `_check_path()` in `sandbox.py` rejects
`,`, `:`, `=` in paths; `test_sandbox_rejects_bad_inputs` in `tests/test_phase2.py` tests exactly
that string.

## Smart contract verification (the most distinctive feature — lean into it)

**"How does a finding become 'verified' instead of just 'detected'?"**
The one to nail. Static detector flags a pattern (e.g. reentrancy) → `app/contracts/testgen.py`
either finds a project-supplied exploit test (annotated `// defisentinel:verifies`) or generates
one for simple cases (no-arg constructor, primitive param types — explicitly refuses to guess on
anything else) → runs it in the Foundry sandbox via `app/services/verify.py` → **the test passes
if and only if the exploit condition is reproduced**. Only then is the finding promoted.

**"Tell me about a bug you actually caught."**
Use this real one: "My first reentrancy test generator pre-funded the attacker contract with
`vm.deal`. That's a real bug — it meant the test could show the attacker ending with more ETH than
it deposited even on a *safe* vault, because the pre-funded balance alone satisfies the assertion:
a false 'verified reentrancy' on code that isn't vulnerable. I caught it by rereading the generated
Solidity by eye instead of trusting that my tests passed, rewrote it so the attacker's only funds
are what it deposits during the attack, and added a regression test
(`test_generate_reentrancy...` in `tests/test_phase4.py`, which asserts
`vm.deal(address(atk)...)` never appears in the generated code) so that bug can't come back
silently." Shows: you test your own test generators, you think about false positives in security
tooling specifically, and you write regression tests for your own near-misses.

## ML/AI questions (expect skepticism — answer it head-on)

**"Why build Isolation Forest from scratch instead of using scikit-learn?"**
Be honest: no network access to install it in the build environment. The answer that matters more:
"I implemented the actual algorithm (`app/ml/anomaly.py`) — random-split trees, path-length
anomaly scoring, the c(n) normalization from the original Liu/Ting/Zhou paper — not a stand-in.
Tested against an obvious outlier and against uniform data, to confirm it doesn't invent false
anomalies on clean input. But I did *not* wire it into the live pipeline, because DeFiSentinel
doesn't actually collect real transaction/behavioral data yet — scoring synthetic numbers and
presenting them as signal would be dishonest. It's built and tested, waiting on a real data
source." This shows judgment, not just capability.

**"How did you prevent your AI Investigator from hallucinating?"**
Three mechanisms (`app/ai/investigator.py`), in order:
1. The default provider (`OfflineTemplateProvider`) doesn't generate free text at all — it only
   reassembles structured evidence already in the finding. It's a deterministic template, not an LLM.
2. For a real LLM provider, output is schema-validated (`app/ai/schema.py::validate`): the
   fingerprint has to match a real finding in that scan, and every citation has to come from an
   actual RAG retrieval that was performed.
3. Any failure — bad JSON, a hallucinated reference, a provider error — falls back to the offline
   path. It never surfaces unvalidated model output. Tested with adversarial providers that
   hallucinate, return garbage, and raise.

**"How do you know your prioritization model is any good?"**
Be honest: trained on a small, hand-labeled synthetic dataset (~40 examples,
`app/ml/priority_data.py`), not real analyst triage history. 97.5% training accuracy — a toy-dataset
number, not a claim about real-world precision/recall. Good detail to mention: a mid-severity
smart-contract finding scored lower than a low-severity finding in one sanity check, because a
linear model trained on 40 examples doesn't generalize perfectly across every feature combination —
and that was documented honestly rather than tuned away. Shows you understand the difference
between "my code runs" and "my model is validated."

**"What's SHAP, and why do you say yours is 'exact, not approximate'?"**
SHAP values attribute a prediction to each input feature. For a *linear* model, the exact Shapley
value for feature i has a closed form: `weight_i * (x_i - mean_i)`. `app/ml/priority_model.py`
computes that directly — not an approximation via sampling, which real SHAP needs for complex
models. Good follow-up to have ready: "if I swapped in a gradient-boosted tree, I'd need real SHAP
(TreeSHAP), because the closed form no longer applies."

## Engineering practice / testing questions

**"How did you test code that needs Docker/FastAPI/Postgres when you didn't have them available?"**
Be upfront: "I built this in a sandboxed environment with no network access and FastAPI/pytest not
installed. I wrote a small pytest-compatible shim so I could still run 99 pure-logic tests — the
state machine, detectors, the verification harness, the policy engine, the ML modules. But I was
explicit in the README that the FastAPI HTTP layer itself (`tests/test_api.py`) was never actually
executed — it's syntax-checked and logically reviewed, not run. I'd rather say that clearly than
claim a green test suite I didn't actually see pass."

**"Tell me about a design decision you'd defend under pushback."**
Storing evidence chains / attack paths / gaps as JSON in `scan.metadata` instead of normalized
tables. Defense: "These are derived, recomputable from the findings table — not source of truth.
JSON was the right tradeoff to get the full pipeline working end-to-end fast. The backlog says this
becomes a real table once cross-scan trend queries matter — e.g. 'show me attack paths that have
persisted across 3 scans' is a query JSON can't do well, and that's the actual trigger to migrate
it, not just 'JSON feels wrong.'"

## Questions to ask them back

- "How do you handle findings that are correct but the team has accepted the risk — is there a
  triage workflow, or does it just reappear every scan?" (ties to your own backlog item)
- "For a security tool specifically, how do you measure false-positive rate before it ships to
  customers?" (ties to your own honesty about the synthetic ML dataset)

## One thing to watch for

Don't over-narrate the unfinished parts unprompted — mention Phase 6/8 gaps only if asked "what
would you do next" or "what's not done." Leading with limitations before anyone asks reads as
under-confidence, not honesty. Let the strong parts (the reentrancy bug story, the sandbox
hardening, the verification semantics) carry the first two minutes.
