from app.findings.schema import NormalizedFinding
from app.intelligence.attack_paths import build_attack_paths
from app.intelligence.correlate import correlate
from app.intelligence.gaps import find_security_gaps
from app.intelligence.risk import risk_summary, score_attack_path, score_finding


def mk(tool, rule, sev, cat, path, fn="", contract=None, conf="medium", evidence="detected"):
    extra = {"contract": contract, "function": fn} if contract else {}
    return NormalizedFinding(tool, rule, rule, sev, category=cat, file_path=path, confidence=conf,
                             evidence_level=evidence, extra=extra).finalize(discriminator=f"{contract}.{fn}")


# ---------- correlation ----------
def test_correlate_groups_by_component_and_function():
    a = mk("slither", "sol.reentrancy-eth", "high", "smart_contract", "Vault.sol", "withdraw", "Vault")
    b = mk("defisentinel", "sol.reentrancy-eth", "high", "smart_contract", "Vault.sol", "withdraw", "Vault")
    c = mk("semgrep", "py.sql", "medium", "sast", "app.py")
    chains = correlate([a, b, c])
    assert len(chains) == 2
    vault_chain = next(c for c in chains if c.component == "Vault.sol::Vault")
    assert vault_chain.tools == {"slither", "defisentinel"} and len(vault_chain.findings) == 2
    assert vault_chain.evidence_types == {"static"}


def test_correlate_tracks_verified_and_severity():
    a = mk("slither", "sol.reentrancy-eth", "medium", "smart_contract", "V.sol", "w", "V", evidence="verified")
    b = mk("slither", "sol.tx-origin-auth", "high", "smart_contract", "V.sol", "w", "V")
    chains = correlate([a, b])
    assert chains[0].any_verified and chains[0].max_severity == "high"


# ---------- attack paths ----------
def test_attack_path_labels():
    verified = mk("defisentinel", "sol.reentrancy-eth", "high", "smart_contract", "V.sol", "w", "V",
                  evidence="verified")
    observed_a = mk("slither", "sol.missing-access-control", "high", "smart_contract", "V2.sol", "x", "V2")
    observed_b = mk("defisentinel", "sol.missing-access-control", "high", "smart_contract", "V2.sol", "x", "V2")
    potential = mk("semgrep", "py.eval", "high", "sast", "app.py")
    low_only = mk("semgrep", "py.info", "low", "sast", "info.py")

    findings = [verified, observed_a, observed_b, potential, low_only]
    chains = correlate(findings)
    paths = build_attack_paths(chains, findings)
    labels = {p.component: p.label for p in paths}
    assert labels["V.sol::V"] == "verified"
    assert labels["V2.sol::V2"] == "observed"
    assert labels["app.py"] == "potential"
    assert "info.py" not in labels                      # low severity, unverified -> excluded
    assert paths[0].label == "verified"                  # sorted verified first
    assert "Exploit condition reproduced" in paths[0].steps[1]
    assert paths[0].impact == "Loss of funds via reentrant withdrawal"


def test_attack_path_impact_fallback_when_unmapped():
    f = mk("semgrep", "custom.unmapped-rule", "high", "sast", "x.py")
    paths = build_attack_paths(correlate([f]), [f])
    assert "needs manual review" in paths[0].impact


# ---------- security gaps ----------
def test_gaps_detect_missing_controls():
    profile = {"ci_cd": [], "manifests": [{"path": "requirements.txt", "ecosystem": "pypi"}],
              "potential_secret_files": [], "has_web_api": True,
              "containers": {"dockerfiles": ["Dockerfile"]}, "iac": {"terraform": ["a.tf"]},
              "smart_contracts": {"files": ["A.sol"], "frameworks": []}}
    gaps = find_security_gaps(profile, {"builtin": {"status": "ok"}}, [])
    ids = {g.id for g in gaps}
    assert "gap.no-ci" in ids
    assert "gap.no-dependency-scanning" in ids
    assert "gap.unverified-authorization" in ids
    assert "gap.container-scan-clean-or-skipped" in ids
    assert "gap.iac-scan-not-run" in ids
    assert "gap.no-dynamic-verification" in ids


def test_gaps_quiet_when_covered():
    profile = {"ci_cd": [{"path": ".github/workflows/ci.yml", "system": "github_actions"}],
              "manifests": [], "potential_secret_files": [".env"], "has_web_api": False,
              "containers": {"dockerfiles": []}, "iac": {}, "smart_contracts": {"files": [], "frameworks": []}}
    gaps = find_security_gaps(profile, {"builtin": {"status": "ok"}}, [])
    assert gaps == []


def test_gaps_surface_engine_failures():
    profile = {"ci_cd": [{"path": "x", "system": "github_actions"}], "manifests": [],
              "potential_secret_files": [], "has_web_api": False, "containers": {"dockerfiles": []},
              "iac": {}, "smart_contracts": {"files": [], "frameworks": []}}
    gaps = find_security_gaps(profile, {"trivy": {"status": "failed", "detail": "boom"}}, [])
    g = next(g for g in gaps if g.id == "gap.engine-failed.trivy")
    assert g.detail == "boom"


# ---------- risk engine ----------
def test_score_finding_ordering():
    verified_secret = mk("gitleaks", "secret.x", "high", "secret", "f", conf="high", evidence="verified")
    low_sast = mk("semgrep", "x", "low", "sast", "f")
    assert score_finding(verified_secret) > score_finding(low_sast)
    assert 0 <= score_finding(low_sast) <= 100 and 0 <= score_finding(verified_secret) <= 100


def test_score_attack_path_ordering():
    from types import SimpleNamespace
    v = SimpleNamespace(label="verified", finding_count=3, evidence_types=["static", "dynamic"])
    p = SimpleNamespace(label="potential", finding_count=1, evidence_types=["static"])
    assert score_attack_path(v) > score_attack_path(p)


def test_risk_summary_top_findings_and_counts():
    f1 = mk("gitleaks", "secret.aws", "critical", "secret", "a", conf="high", evidence="verified")
    f2 = mk("semgrep", "py.x", "low", "sast", "b")
    findings = [f1, f2]
    chains = correlate(findings)
    paths = build_attack_paths(chains, findings)
    gaps = find_security_gaps({"ci_cd": [{"path": "x", "system": "github_actions"}], "manifests": [],
                               "potential_secret_files": [], "has_web_api": False,
                               "containers": {"dockerfiles": []}, "iac": {},
                               "smart_contracts": {"files": [], "frameworks": []}},
                              {"builtin": {"status": "ok"}}, [])
    risk = risk_summary(findings, paths, gaps)
    assert risk["top_findings"][0]["fingerprint"] == f1.fingerprint
    assert risk["overall_risk_score"] >= 0
    assert risk["verified_attack_paths"] + risk["observed_attack_paths"] + risk["potential_attack_paths"] \
        == len(paths)


def test_risk_summary_empty():
    risk = risk_summary([], [], [])
    assert risk["overall_risk_score"] == 0 and risk["top_findings"] == []
