from app.findings.adapters import bandit, checkov, gitleaks, pipaudit, semgrep, slither, trivy

PARSERS = {"semgrep": semgrep.parse, "bandit": bandit.parse, "gitleaks": gitleaks.parse,
           "trivy": trivy.parse, "checkov": checkov.parse, "pip-audit": pipaudit.parse,
           "slither": slither.parse}
