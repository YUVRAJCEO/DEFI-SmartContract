from types import SimpleNamespace

from app.findings.schema import NormalizedFinding
from app.services.policy import DEFAULT_RULES, evaluate, merge_rules


def mk(sev, rule="r", evidence="detected", cat="sast"):
    return NormalizedFinding("t", rule, rule, sev, category=cat, evidence_level=evidence).finalize()


def path(label):
    return SimpleNamespace(label=label)


def test_pass_with_no_findings():
    r = evaluate([], [], [])
    assert r.decision == "PASS" and r.reasons == []


def test_block_on_verified_attack_path():
    r = evaluate([], [path("verified")], [])
    assert r.decision == "BLOCK" and "verified attack path" in r.reasons[0]


def test_block_on_critical_finding_detected():
    r = evaluate([mk("critical")], [], [])
    assert r.decision == "BLOCK"


def test_no_block_on_suspected_critical():
    r = evaluate([mk("critical", evidence="suspected")], [], [])
    assert r.decision != "BLOCK"   # below default min-evidence (detected)


def test_warn_on_high_severity():
    r = evaluate([mk("high")], [], [])
    assert r.decision == "WARN"


def test_warn_on_gap_threshold():
    gaps = [SimpleNamespace(severity="medium")] * 3
    r = evaluate([], [], gaps)
    assert r.decision == "WARN" and "security gap" in r.reasons[0]


def test_warn_on_observed_path():
    r = evaluate([], [path("observed")], [])
    assert r.decision == "WARN"


def test_pass_below_thresholds():
    r = evaluate([mk("low"), mk("medium")], [path("potential")], [SimpleNamespace(severity="low")])
    assert r.decision == "PASS"


def test_ignore_rule_ids_suppresses():
    rules = {"ignore_rule_ids": ["bad-rule"]}
    f = mk("critical", rule="bad-rule")
    assert evaluate([f], [], [], rules).decision == "PASS"


def test_ignore_categories_suppresses():
    f = mk("critical", cat="ci_cd")
    assert evaluate([f], [], [], {"ignore_categories": ["ci_cd"]}).decision == "PASS"


def test_custom_block_threshold_stricter():
    rules = {"block_on": {"finding_severity_at_least": "medium", "finding_min_evidence": "detected"}}
    r = evaluate([mk("medium")], [], [], rules)
    assert r.decision == "BLOCK"


def test_merge_rules_deep_merges_without_losing_defaults():
    merged = merge_rules({"block_on": {"finding_severity_at_least": "high"}})
    assert merged["block_on"]["finding_severity_at_least"] == "high"
    assert merged["block_on"]["verified_attack_paths_at_least"] == \
        DEFAULT_RULES["block_on"]["verified_attack_paths_at_least"]
    assert merged["warn_on"] == DEFAULT_RULES["warn_on"]


def test_policy_version_recorded():
    assert evaluate([], [], [], policy_version=7).policy_version == 7


def test_block_takes_priority_over_warn():
    r = evaluate([mk("critical"), mk("high")], [], [])
    assert r.decision == "BLOCK" and not any("severity >= high" in x for x in r.reasons)
